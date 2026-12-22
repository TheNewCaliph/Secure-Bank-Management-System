"""SBMS integration test (Stage 2: Stage 1 checklist + security checklist).

Run seed.py once (and setupKeys.py), start server.py, then:
    python testFlow.py [host] [port]

Run it from the sbms/ folder on the machine that has bank.db and keys/: it reads
the demo users' TOTP secrets from bank.db and the bank's public key from keys/.
Exits with status 0 if every check passes, 1 otherwise. Safe to re-run: it
creates uniquely named users each time.
"""

import secrets
import socket
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone

try:
    import pyotp
except ImportError:
    sys.exit("testFlow.py needs pyotp:  pip install pyotp")

try:
    import database
    import security
    from protocol import sendMsg, recvMsg
except ImportError:
    try:
        from . import database, security
        from .protocol import sendMsg, recvMsg
    except ImportError as exc:
        sys.exit(f"Cannot import project modules ({exc}). Run from the sbms/ folder.")

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5050
LARGE_TRANSFER_LIMIT = 100000

passed = 0
failed = 0
usedSecrets = []  # passwords and codes sent, to prove they never reach the audit log


def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}" + (f"  -> {detail}" if detail else ""))
    return bool(condition)


def section(title):
    print(f"\n{title}")


class Client:
    """One connection plus its session token."""

    def __init__(self):
        self.sock = socket.create_connection((HOST, PORT), timeout=10)
        self.token = None

    def call(self, action, data=None, token="__own__"):
        session = self.token if token == "__own__" else token
        sendMsg(self.sock, {"action": action, "session": session, "data": data or {}})
        return recvMsg(self.sock)

    def login(self, username, password, otp=None):
        data = {"username": username, "password": password}
        if otp is not None:
            data["otp"] = otp
        usedSecrets.append(password)
        if otp:
            usedSecrets.append(otp)
        resp = self.call("login", data, token=None)
        if resp.get("ok"):
            self.token = resp["data"]["session"]
        return resp

    def loginWith(self, user, offset=0):
        """Log in with a fresh valid code (offset in seconds shifts the code's time)."""
        return self.login(user["username"], user["password"], code(user["secret"], offset))

    def close(self):
        self.sock.close()


# ---------- small helpers ----------

def isOk(resp):
    return isinstance(resp, dict) and resp.get("ok") is True


def isErr(resp, errorCode):
    return isinstance(resp, dict) and resp.get("ok") is False and resp.get("error") == errorCode


def dataOf(resp):
    return resp.get("data", {}) if isOk(resp) else {}


def code(secret, offset=0):
    """TOTP code for now + offset seconds. +-120 s is well outside the allowed drift."""
    if not secret:
        return "000000"  # the missing secret is reported by an earlier failed check
    return pyotp.TOTP(secret).at(time.time() + offset)


def secretOf(username):
    user = database.getUserByUsername(username)
    return (user or {}).get("totpSecret")


def seeded(username, password):
    return {"username": username, "password": password, "secret": secretOf(username)}


def newUser(admin, role, tag):
    """Admin creates a user and returns its credentials including the OTP secret."""
    username = f"{tag}"
    password = f"pw-{secrets.token_hex(4)}"
    resp = admin.call("createUser", {"username": username, "password": password, "role": role})
    user = {"username": username, "password": password,
            "secret": dataOf(resp).get("otpSecret"), "userId": dataOf(resp).get("userId")}
    return user, resp


def tsNow(offsetSeconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offsetSeconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def newKeyPair():
    """Return (privatePem, publicPem), whatever order security.newUserKeys uses."""
    pair = security.newUserKeys()
    items = list(pair.values()) if isinstance(pair, dict) else list(pair)
    private = next(p for p in items if "PRIVATE" in p)
    public = next(p for p in items if "PUBLIC" in p)
    return private, public


def transferData(privatePem, fromNo, toNo, amount, otp=None, ts=None, signAmount=None):
    """Transfer request data, signed as the work plan says (canonical from/to/amount/ts)."""
    ts = ts or tsNow()
    payload = {"from": fromNo, "to": toNo, "amount": signAmount if signAmount is not None else amount, "ts": ts}
    data = {"fromAccountNo": fromNo, "toAccountNo": toNo, "amount": amount, "ts": ts,
            "signature": security.signWith(privatePem, security.canonical(payload))}
    if otp is not None:
        data["otp"] = otp
        usedSecrets.append(otp)
    return data


def receiptOk(data):
    receipt, sig = data.get("receipt"), data.get("receiptSig")
    if not isinstance(receipt, dict) or not isinstance(sig, str):
        return False
    return bool(security.bankVerify(security.canonical(receipt), sig))


def balanceOf(client, accountNo):
    return dataOf(client.call("viewBalance", {"accountNo": accountNo})).get("balance")


def unlockInDb(username):
    """Simulate the 15 minutes passing, without waiting."""
    conn = sqlite3.connect(database.DB_PATH, timeout=10)
    try:
        with conn:
            conn.execute("UPDATE users SET lockedUntil = NULL, failedLogins = 0 WHERE username = ?;", (username,))
    finally:
        conn.close()


def lockedUntilInDb(username):
    conn = sqlite3.connect(database.DB_PATH, timeout=10)
    try:
        row = conn.execute("SELECT lockedUntil FROM users WHERE username = ?;", (username,)).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def stop(reason):
    """End the run early (later checks need what just failed) and report the totals."""
    print(f"\nStopping early: {reason}. Fix the failures above and run again.")
    print(f"\n{passed} passed, {failed} failed")
    return 1


def main():
    suffix = secrets.token_hex(3)

    try:
        a = Client()
        b = Client()
    except OSError as exc:
        print(f"Cannot connect to the server at {HOST}:{PORT} ({exc}). Start server.py first.")
        return 1

    admin = seeded("admin", "admin123")
    sara = seeded("sara", "sara123")
    if not admin["secret"] or not sara["secret"]:
        print("The demo users have no TOTP secret in bank.db. Run seed.py (Stage 2 version) first.")
        return 1

    # 1. two clients at once
    section("1. Server accepts two clients at the same time")
    ra = a.loginWith(admin)
    rb = b.loginWith(sara)
    check("admin logs in on client A (password + code)", isOk(ra), ra)
    check("sara logs in on client B while A is connected", isOk(rb), rb)
    check("login returns userId, role, alerts and session",
          {"userId", "role", "alerts", "session"} <= set(dataOf(ra)), ra)
    check("login response never contains the password or hash",
          "password" not in dataOf(ra) and "password" not in dataOf(rb))
    check("both clients still work (interleaved requests)",
          isOk(a.call("listUsers")) and isOk(b.call("myAccounts")))
    saraAccounts = dataOf(b.call("myAccounts")).get("accounts", [])
    saraNo = saraAccounts[0]["accountNo"] if saraAccounts else None
    check("sara has an account", saraNo is not None, saraAccounts)
    saraStart = balanceOf(b, saraNo) if saraNo else None
    if saraNo is None:
        return stop("sara has no account (run seed.py)")

    startLog = dataOf(a.call("viewAuditLog", {"limit": 1})).get("entries", [])
    startLogId = startLog[0]["logId"] if startLog else 0

    # 2. login failures
    section("2. Wrong password and bad input")
    c = Client()
    check("wrong password returns INVALID_LOGIN",
          isErr(c.login("admin", "wrong-password", code(admin["secret"])), "INVALID_LOGIN"))
    check("unknown user returns INVALID_LOGIN",
          isErr(c.login("nobody-here", "x", "123456"), "INVALID_LOGIN"))
    check("missing password returns BAD_REQUEST",
          isErr(c.call("login", {"username": "admin"}, token=None), "BAD_REQUEST"))
    check("non-text otp returns BAD_REQUEST",
          isErr(c.call("login", {"username": "admin", "password": "admin123", "otp": 123456}, token=None),
                "BAD_REQUEST"))
    c.close()

    # 3. admin actions
    section("3. Admin creates a teller, lists users, changes a role")
    teller, r = newUser(a, "teller", f"tellerT{suffix}")
    check("createUser returns userId and a one-time otpSecret",
          isOk(r) and "userId" in dataOf(r) and bool(dataOf(r).get("otpSecret")), r)
    check("otpSecret is a base32 string the authenticator app can use",
          bool(teller["secret"]) and pyotp.TOTP(teller["secret"]).now().isdigit())
    check("duplicate username returns DUPLICATE_USER",
          isErr(a.call("createUser", {"username": teller["username"], "password": "x", "role": "teller"}),
                "DUPLICATE_USER"))
    check("invalid role returns BAD_REQUEST",
          isErr(a.call("createUser", {"username": f"bad{suffix}", "password": "x", "role": "boss"}),
                "BAD_REQUEST"))
    users = dataOf(a.call("listUsers")).get("users", [])
    mine = [u for u in users if u["username"] == teller["username"]]
    check("listUsers shows the new teller without passwords or secrets",
          len(mine) == 1 and mine[0]["role"] == "teller"
          and not ({"password", "totpSecret", "publicKey"} & set(mine[0])), mine)
    stored = database.getUserByUsername(teller["username"]) or {}
    check("the stored password is a bcrypt hash, not the password",
          str(stored.get("password", "")).startswith("$2") and stored.get("password") != teller["password"])
    check("changeRole to customer works",
          isOk(a.call("changeRole", {"userId": teller["userId"], "role": "customer"})))
    users = dataOf(a.call("listUsers")).get("users", [])
    check("listUsers shows the changed role",
          any(u["userId"] == teller["userId"] and u["role"] == "customer" for u in users))
    check("changeRole back to teller works",
          isOk(a.call("changeRole", {"userId": teller["userId"], "role": "teller"})))
    check("changeRole on unknown user returns NOT_FOUND",
          isErr(a.call("changeRole", {"userId": 999999, "role": "teller"}), "NOT_FOUND"))
    check("changeRole with bad role returns BAD_REQUEST",
          isErr(a.call("changeRole", {"userId": teller["userId"], "role": "boss"}), "BAD_REQUEST"))

    # 4. teller opens account
    section("4. Teller opens an account for a new customer")
    t = Client()
    check("new teller logs in with password and code", isOk(t.loginWith(teller)))
    custName, custPass = f"custT{suffix}", f"pw-{secrets.token_hex(4)}"
    r = t.call("openAccount", {"username": custName, "password": custPass,
                               "cnic": "42101-9999999-9", "initialDeposit": 250000})
    accountNo = dataOf(r).get("accountNo")
    check("openAccount returns userId, a 10-digit accountNo and an otpSecret",
          isOk(r) and "userId" in dataOf(r) and isinstance(accountNo, str) and len(accountNo) == 10
          and accountNo.isdigit() and bool(dataOf(r).get("otpSecret")), r)
    cust = {"username": custName, "password": custPass, "secret": dataOf(r).get("otpSecret")}
    if not accountNo or not cust["secret"]:
        return stop("the teller could not open the customer's account")

    # 5. teller views balance
    section("5. Teller views that customer's balance")
    r = t.call("viewBalance", {"accountNo": accountNo}) if accountNo else None
    check("teller sees balance 250000", r is not None and isOk(r) and dataOf(r).get("balance") == 250000, r)

    # 6. customer sees account
    section("6. New customer logs in and sees their account")
    cl = Client()
    check("customer logs in with password and code", isOk(cl.loginWith(cust)))
    accounts = dataOf(cl.call("myAccounts")).get("accounts", [])
    check("My Accounts lists the new account",
          any(acc.get("accountNo") == accountNo and acc.get("balance") == 250000 for acc in accounts),
          accounts)
    priv1, pub1 = newKeyPair()
    check("registerKey stores the customer's public key", isOk(cl.call("registerKey", {"publicKey": pub1})))

    # 7. deposit, withdraw, signed transfer, receipts
    section("7. Deposit, withdraw and signed transfer to sara (with receipts)")
    r1 = cl.call("deposit", {"accountNo": accountNo, "amount": 5000})
    check("deposit 5000 -> balance 255000", isOk(r1) and dataOf(r1).get("balance") == 255000, r1)
    check("deposit returns a receipt the bank's signature verifies", receiptOk(dataOf(r1)), r1)
    tampered = {**dataOf(r1), "receipt": {**dataOf(r1).get("receipt", {}), "amount": 999999}}
    check("an altered receipt is rejected", not receiptOk(tampered))
    r2 = cl.call("withdraw", {"accountNo": accountNo, "amount": 2000})
    check("withdraw 2000 -> balance 253000", isOk(r2) and dataOf(r2).get("balance") == 253000, r2)
    check("withdraw receipt verifies", receiptOk(dataOf(r2)), r2)
    r3 = cl.call("transfer", transferData(priv1, accountNo, saraNo, 3000))
    check("signed transfer of 3000 to sara -> balance 250000",
          isOk(r3) and dataOf(r3).get("balance") == 250000, r3)
    check("transfer receipt verifies", receiptOk(dataOf(r3)), r3)
    check("customer balance is 250000", balanceOf(cl, accountNo) == 250000)
    check("sara's balance went up by 3000",
          saraStart is not None and balanceOf(b, saraNo) == saraStart + 3000)

    # 8. signature checks
    section("8. Transfer signatures")
    before = balanceOf(cl, accountNo)
    check("altered amount (signature for another amount) -> BAD_SIGNATURE",
          isErr(cl.call("transfer", transferData(priv1, accountNo, saraNo, 4000, signAmount=40)),
                "BAD_SIGNATURE"))
    check("missing signature -> BAD_SIGNATURE",
          isErr(cl.call("transfer", {"fromAccountNo": accountNo, "toAccountNo": saraNo,
                                     "amount": 100, "ts": tsNow()}), "BAD_SIGNATURE"))
    check("signature older than 5 minutes -> BAD_SIGNATURE",
          isErr(cl.call("transfer", transferData(priv1, accountNo, saraNo, 100, ts=tsNow(-600))),
                "BAD_SIGNATURE"))
    otherPriv, _ = newKeyPair()
    check("signature from a key that is not registered -> BAD_SIGNATURE",
          isErr(cl.call("transfer", transferData(otherPriv, accountNo, saraNo, 100)), "BAD_SIGNATURE"))
    check("rejected transfers moved no money", balanceOf(cl, accountNo) == before)

    # 9. large transfer needs an OTP
    section("9. Transfer above Rs 100,000 needs a valid OTP")
    big = LARGE_TRANSFER_LIMIT + 20000
    check("no otp -> OTP_REQUIRED",
          isErr(cl.call("transfer", transferData(priv1, accountNo, saraNo, big)), "OTP_REQUIRED"))
    check("expired otp -> INVALID_OTP",
          isErr(cl.call("transfer", transferData(priv1, accountNo, saraNo, big, otp=code(cust["secret"], -120))),
                "INVALID_OTP"))
    check("no money moved without a valid otp", balanceOf(cl, accountNo) == before)
    r4 = cl.call("transfer", transferData(priv1, accountNo, saraNo, big, otp=code(cust["secret"])))
    check("valid otp -> transfer posted, balance 130000",
          isOk(r4) and dataOf(r4).get("balance") == before - big, r4)
    check("large transfer receipt verifies", receiptOk(dataOf(r4)), r4)
    check("sara received 123000 in total",
          saraStart is not None and balanceOf(b, saraNo) == saraStart + 3000 + big)

    # 10. insufficient funds
    section("10. Insufficient funds")
    check("withdraw more than balance -> INSUFFICIENT_FUNDS",
          isErr(cl.call("withdraw", {"accountNo": accountNo, "amount": 10000000}), "INSUFFICIENT_FUNDS"))
    check("transfer more than balance -> INSUFFICIENT_FUNDS",
          isErr(cl.call("transfer", transferData(priv1, accountNo, saraNo, 10000000,
                                                 otp=code(cust["secret"]))), "INSUFFICIENT_FUNDS"))
    check("balance unchanged after failed attempts", balanceOf(cl, accountNo) == before - big)

    # 11. history
    section("11. History, newest first")
    txs = dataOf(cl.call("history", {"accountNo": accountNo})).get("transactions", [])
    check("history has four transactions", len(txs) == 4, txs)
    if len(txs) == 4:
        check("newest first (large transfer, transfer, withdraw, deposit)",
              [x["type"] for x in txs] == ["transfer", "transfer", "withdraw", "deposit"], txs)
        check("amounts match", [x["amount"] for x in txs] == [big, 3000, 2000, 5000], txs)
        check("seq numbers descend", txs[0]["seq"] > txs[1]["seq"] > txs[2]["seq"] > txs[3]["seq"])
        check("history rows have seq, type, from, to, amount, createdAt",
              all({"seq", "type", "from", "to", "amount", "createdAt"} <= set(x) for x in txs), txs[0])

    # 12. ownership
    section("12. Customer cannot see sara's account")
    check("viewBalance on sara's account -> ACCESS_DENIED",
          isErr(cl.call("viewBalance", {"accountNo": saraNo}), "ACCESS_DENIED"))
    check("history on sara's account -> ACCESS_DENIED",
          isErr(cl.call("history", {"accountNo": saraNo}), "ACCESS_DENIED"))

    # 13. role checks
    section("13. Role checks")
    check("teller deposit -> ACCESS_DENIED",
          isErr(t.call("deposit", {"accountNo": accountNo, "amount": 100}), "ACCESS_DENIED"))
    check("customer createUser -> ACCESS_DENIED",
          isErr(cl.call("createUser", {"username": f"x{suffix}", "password": "x", "role": "admin"}),
                "ACCESS_DENIED"))
    check("customer listUsers -> ACCESS_DENIED", isErr(cl.call("listUsers"), "ACCESS_DENIED"))
    check("customer viewAuditLog -> ACCESS_DENIED",
          isErr(cl.call("viewAuditLog", {"limit": 5}), "ACCESS_DENIED"))
    check("teller changeRole -> ACCESS_DENIED",
          isErr(t.call("changeRole", {"userId": teller["userId"], "role": "admin"}), "ACCESS_DENIED"))
    check("customer openAccount -> ACCESS_DENIED",
          isErr(cl.call("openAccount", {"username": f"y{suffix}", "password": "x",
                                        "cnic": "42101-1111111-1", "initialDeposit": 0}), "ACCESS_DENIED"))
    check("teller registerKey is allowed (any logged-in user)",
          isOk(t.call("registerKey", {"publicKey": newKeyPair()[1]})))

    # 14. key registration
    section("14. registerKey")
    for label, bad in (("text that is not a key", "not a key"), ("empty text", ""),
                       ("a number", 12345), ("a private key", newKeyPair()[0])):
        check(f"registerKey with {label} -> BAD_REQUEST",
              isErr(cl.call("registerKey", {"publicKey": bad}), "BAD_REQUEST"))
    check("registerKey with no publicKey -> BAD_REQUEST", isErr(cl.call("registerKey", {}), "BAD_REQUEST"))
    priv2, pub2 = newKeyPair()
    check("registering a new key replaces the old one", isOk(cl.call("registerKey", {"publicKey": pub2})))
    check("a transfer signed with the old key -> BAD_SIGNATURE",
          isErr(cl.call("transfer", transferData(priv1, accountNo, saraNo, 100)), "BAD_SIGNATURE"))
    check("a transfer signed with the new key is posted",
          isOk(cl.call("transfer", transferData(priv2, accountNo, saraNo, 100))))

    # 15. logout
    section("15. Actions after logout")
    oldToken = cl.token
    check("logout succeeds", isOk(cl.call("logout")))
    check("action after logout -> NOT_LOGGED_IN",
          isErr(cl.call("myAccounts", token=oldToken), "NOT_LOGGED_IN"))
    check("request with no session -> NOT_LOGGED_IN", isErr(cl.call("myAccounts", token=None), "NOT_LOGGED_IN"))
    t.call("logout")

    # 16. MFA at login
    section("16. Login needs the one-time code")
    mfa, _ = newUser(a, "customer", f"mfaT{suffix}")
    m = Client()
    check("right password but no code -> OTP_REQUIRED",
          isErr(m.login(mfa["username"], mfa["password"]), "OTP_REQUIRED"))
    check("empty code -> OTP_REQUIRED", isErr(m.login(mfa["username"], mfa["password"], ""), "OTP_REQUIRED"))
    check("expired code (2 minutes old) -> INVALID_OTP", isErr(m.loginWith(mfa, -120), "INVALID_OTP"))
    check("code from the future -> INVALID_OTP", isErr(m.loginWith(mfa, 120), "INVALID_OTP"))
    r = m.loginWith(mfa)
    check("correct password and code -> login OK", isOk(r), r)
    alerts = dataOf(r).get("alerts", [])
    check("login delivers the alerts from the two failed codes",
          len(alerts) >= 2 and all({"message", "createdAt"} <= set(x) for x in alerts), alerts)
    m.call("logout")
    r = m.loginWith(mfa)
    check("alerts were marked read: next login has none", isOk(r) and dataOf(r).get("alerts") == [], r)
    m.call("logout")
    for _ in range(6):
        m.login(mfa["username"], mfa["password"])
    r = m.loginWith(mfa)
    check("a missing code is not counted as a failed login (6 of them, no lockout)", isOk(r), r)
    m.call("logout")
    for _ in range(3):
        m.login(mfa["username"], "wrong-password", code(mfa["secret"]))
    check("login after 3 failures still works", isOk(m.loginWith(mfa)))
    m.call("logout")
    results = [m.login(mfa["username"], "wrong-password", code(mfa["secret"])) for _ in range(4)]
    check("a successful login resets the failure count (4 more failures, no lockout)",
          all(isErr(x, "INVALID_LOGIN") for x in results), results)
    m.close()

    # 17. lockout
    section("17. Five failures lock the account")
    lock, _ = newUser(a, "customer", f"lockT{suffix}")
    lk = Client()
    first = [lk.login(lock["username"], "wrong-password", code(lock["secret"])) for _ in range(4)]
    check("failures 1 to 4 -> INVALID_LOGIN", all(isErr(x, "INVALID_LOGIN") for x in first), first)
    check("failure 5 -> ACCOUNT_LOCKED",
          isErr(lk.login(lock["username"], "wrong-password", code(lock["secret"])), "ACCOUNT_LOCKED"))
    check("the lock time is stored", bool(lockedUntilInDb(lock["username"])))
    check("right password and code while locked -> ACCOUNT_LOCKED", isErr(lk.loginWith(lock), "ACCOUNT_LOCKED"))
    check("right password without code while locked -> ACCOUNT_LOCKED",
          isErr(lk.login(lock["username"], lock["password"]), "ACCOUNT_LOCKED"))
    unlockInDb(lock["username"])
    r = lk.loginWith(lock)
    check("after the lock ends the owner can log in", isOk(r), r)
    messages = [x.get("message", "") for x in dataOf(r).get("alerts", [])]
    check("the owner sees an alert for the failed logins",
          sum("failed" in x.lower() for x in messages) >= 5, messages)
    check("the owner sees an alert for the lockout", any("locked" in x.lower() for x in messages), messages)
    lk.call("logout")
    r = lk.loginWith(lock)
    check("alerts are shown once: next login has none", isOk(r) and dataOf(r).get("alerts") == [], r)
    lk.call("logout")

    otpLock, _ = newUser(a, "customer", f"otpLockT{suffix}")
    results = [lk.login(otpLock["username"], otpLock["password"], code(otpLock["secret"], -120)) for _ in range(4)]
    check("wrong codes 1 to 4 -> INVALID_OTP", all(isErr(x, "INVALID_OTP") for x in results), results)
    check("wrong code 5 -> ACCOUNT_LOCKED",
          isErr(lk.login(otpLock["username"], otpLock["password"], code(otpLock["secret"], -120)),
                "ACCOUNT_LOCKED"))
    check("unknown usernames never lock or crash anything",
          all(isErr(lk.login(f"ghost{suffix}", "x", "123456"), "INVALID_LOGIN") for _ in range(6)))
    lk.close()

    # 18. alerts for denied access
    section("18. The account owner is alerted about denied attempts")
    b.call("logout")
    r = b.loginWith(sara)
    saraAlerts = dataOf(r).get("alerts", [])
    check("sara sees an alert after the customer's denied attempts on her account",
          isOk(r) and len(saraAlerts) >= 1, r)
    b.call("logout")
    r = b.loginWith(sara)
    check("sara's alerts are cleared after being shown", isOk(r) and dataOf(r).get("alerts") == [], r)
    b.call("logout")

    # 19. audit log
    section("19. Audit log shows the requests above")
    r = a.call("viewAuditLog", {"limit": 1000})
    check("viewAuditLog returns entries", isOk(r) and "entries" in dataOf(r), r)
    entries = [e for e in dataOf(r).get("entries", []) if e["logId"] > startLogId]
    check("entries are newest first",
          all(entries[i]["logId"] > entries[i + 1]["logId"] for i in range(len(entries) - 1)))
    check("entries have userId, role, action, target, result, ts",
          bool(entries) and all({"logId", "userId", "role", "action", "target", "result", "ts"} <= set(e)
                                for e in entries))
    leaked = [e for e in entries
              if any(len(s) >= 6 and e.get("target") and s in str(e["target"]) for s in usedSecrets)]
    check("no password or one-time code appears in the audit log", not leaked, leaked[:2])

    def logged(action, result, target=None, role=None):
        for e in entries:
            if e["action"] == action and e["result"] == result:
                if target is not None and e["target"] != target:
                    continue
                if role is not None and e["role"] != role:
                    continue
                return True
        return False

    expected = [
        ("login", "INVALID_LOGIN", "admin", None),
        ("login", "OK", teller["username"], "teller"),
        ("login", "OK", custName, "customer"),
        ("login", "OTP_REQUIRED", mfa["username"], None),
        ("login", "INVALID_OTP", mfa["username"], None),
        ("login", "ACCOUNT_LOCKED", lock["username"], None),
        ("createUser", "OK", teller["username"], "admin"),
        ("createUser", "DUPLICATE_USER", teller["username"], "admin"),
        ("listUsers", "OK", None, "admin"),
        ("changeRole", "OK", None, "admin"),
        ("openAccount", "OK", custName, "teller"),
        ("viewBalance", "OK", accountNo, "teller"),
        ("myAccounts", "OK", None, "customer"),
        ("registerKey", "OK", None, "customer"),
        ("registerKey", "BAD_REQUEST", None, "customer"),
        ("deposit", "OK", accountNo, "customer"),
        ("withdraw", "OK", accountNo, "customer"),
        ("transfer", "OK", f"{accountNo}->{saraNo}", "customer"),
        ("transfer", "BAD_SIGNATURE", f"{accountNo}->{saraNo}", "customer"),
        ("transfer", "OTP_REQUIRED", f"{accountNo}->{saraNo}", "customer"),
        ("transfer", "INVALID_OTP", f"{accountNo}->{saraNo}", "customer"),
        ("withdraw", "INSUFFICIENT_FUNDS", accountNo, "customer"),
        ("history", "OK", accountNo, "customer"),
        ("viewBalance", "ACCESS_DENIED", saraNo, "customer"),
        ("history", "ACCESS_DENIED", saraNo, "customer"),
        ("deposit", "ACCESS_DENIED", accountNo, "teller"),
        ("createUser", "ACCESS_DENIED", None, "customer"),
        ("logout", "OK", None, "customer"),
        ("myAccounts", "NOT_LOGGED_IN", None, None),
    ]
    for action, result, target, role in expected:
        label = f"audit has {action} -> {result}" + (f" ({role})" if role else "")
        check(label, logged(action, result, target, role))
    check("audit row for logged-in requests carries the user id",
          any(e["userId"] is not None and e["action"] == "deposit" for e in entries))

    a.call("logout")
    for client in (a, b, t, cl):
        client.close()

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
