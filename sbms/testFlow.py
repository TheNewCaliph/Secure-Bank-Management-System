"""SBMS Stage 1 integration test (walks the work plan's checklist).

Run seed.py once, start server.py, then:  python testFlow.py [host] [port]
Exits with status 0 if every check passes, 1 otherwise. Safe to re-run: it
creates uniquely named users each time.
"""

import secrets
import socket
import sys

try:
    from protocol import sendMsg, recvMsg
except ImportError:
    from .protocol import sendMsg, recvMsg

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5050

passed = 0
failed = 0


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

    def login(self, username, password):
        resp = self.call("login", {"username": username, "password": password})
        if resp.get("ok"):
            self.token = resp["data"]["session"]
        return resp

    def close(self):
        self.sock.close()


def isOk(resp):
    return isinstance(resp, dict) and resp.get("ok") is True


def isErr(resp, code):
    return isinstance(resp, dict) and resp.get("ok") is False and resp.get("error") == code


def dataOf(resp):
    return resp.get("data", {}) if isOk(resp) else {}


def balanceOf(client, accountNo):
    return dataOf(client.call("viewBalance", {"accountNo": accountNo})).get("balance")


def main():
    suffix = secrets.token_hex(3)
    tellerName, tellerPass = f"tellerT{suffix}", "tellerpass"
    custName, custPass = f"custT{suffix}", "custpass"

    try:
        a = Client()
        b = Client()
    except OSError as exc:
        print(f"Cannot connect to the server at {HOST}:{PORT} ({exc}). Start server.py first.")
        return 1

    # 1. two clients at once
    section("1. Server accepts two clients at the same time")
    ra = a.login("admin", "admin123")
    rb = b.login("sara", "sara123")
    check("admin logs in on client A", isOk(ra), ra)
    check("sara logs in on client B while A is connected", isOk(rb), rb)
    check("login returns userId, role and session",
          {"userId", "role", "session"} <= set(dataOf(ra)), ra)
    check("both clients still work (interleaved requests)",
          isOk(a.call("listUsers")) and isOk(b.call("myAccounts")))
    saraAccounts = dataOf(b.call("myAccounts")).get("accounts", [])
    saraNo = saraAccounts[0]["accountNo"] if saraAccounts else None
    check("sara has an account", saraNo is not None, saraAccounts)
    saraStart = balanceOf(b, saraNo) if saraNo else None

    startLog = dataOf(a.call("viewAuditLog", {"limit": 1})).get("entries", [])
    startLogId = startLog[0]["logId"] if startLog else 0

    # 2. login failures
    section("2. Admin login and wrong password")
    c = Client()
    check("wrong password returns INVALID_LOGIN",
          isErr(c.login("admin", "wrong-password"), "INVALID_LOGIN"))
    check("unknown user returns INVALID_LOGIN",
          isErr(c.login("nobody-here", "x"), "INVALID_LOGIN"))
    check("missing fields return BAD_REQUEST",
          isErr(c.call("login", {"username": "admin"}), "BAD_REQUEST"))
    c.close()

    # 3. admin actions
    section("3. Admin creates a teller, lists users, changes a role")
    r = a.call("createUser", {"username": tellerName, "password": tellerPass, "role": "teller"})
    check("createUser returns userId", isOk(r) and "userId" in dataOf(r), r)
    tellerId = dataOf(r).get("userId")
    check("duplicate username returns DUPLICATE_USER",
          isErr(a.call("createUser", {"username": tellerName, "password": "x", "role": "teller"}),
                "DUPLICATE_USER"))
    check("invalid role returns BAD_REQUEST",
          isErr(a.call("createUser", {"username": f"bad{suffix}", "password": "x", "role": "boss"}),
                "BAD_REQUEST"))
    users = dataOf(a.call("listUsers")).get("users", [])
    mine = [u for u in users if u["username"] == tellerName]
    check("listUsers shows the new teller without passwords",
          len(mine) == 1 and mine[0]["role"] == "teller" and "password" not in mine[0], mine)
    check("changeRole to customer works", isOk(a.call("changeRole", {"userId": tellerId, "role": "customer"})))
    users = dataOf(a.call("listUsers")).get("users", [])
    check("listUsers shows the changed role",
          any(u["userId"] == tellerId and u["role"] == "customer" for u in users))
    check("changeRole back to teller works", isOk(a.call("changeRole", {"userId": tellerId, "role": "teller"})))
    check("changeRole on unknown user returns NOT_FOUND",
          isErr(a.call("changeRole", {"userId": 999999, "role": "teller"}), "NOT_FOUND"))
    check("changeRole with bad role returns BAD_REQUEST",
          isErr(a.call("changeRole", {"userId": tellerId, "role": "boss"}), "BAD_REQUEST"))

    # 4. teller opens account
    section("4. Teller opens an account for a new customer")
    t = Client()
    check("new teller can log in", isOk(t.login(tellerName, tellerPass)))
    r = t.call("openAccount", {"username": custName, "password": custPass,
                               "cnic": "42101-9999999-9", "initialDeposit": 10000})
    accountNo = dataOf(r).get("accountNo")
    check("openAccount returns userId and a 10-digit accountNo",
          isOk(r) and "userId" in dataOf(r) and isinstance(accountNo, str)
          and len(accountNo) == 10 and accountNo.isdigit(), r)

    # 5. teller views balance
    section("5. Teller views that customer's balance")
    r = t.call("viewBalance", {"accountNo": accountNo}) if accountNo else None
    check("teller sees balance 10000", r is not None and isOk(r) and dataOf(r).get("balance") == 10000, r)

    # 6. customer sees account
    section("6. New customer logs in and sees their account")
    cust = Client()
    check("customer logs in", isOk(cust.login(custName, custPass)))
    accounts = dataOf(cust.call("myAccounts")).get("accounts", [])
    check("My Accounts lists the new account",
          any(acc.get("accountNo") == accountNo and acc.get("balance") == 10000 for acc in accounts),
          accounts)

    # 7. deposit, withdraw, transfer
    section("7. Deposit, withdraw and transfer to sara")
    r1 = cust.call("deposit", {"accountNo": accountNo, "amount": 5000})
    check("deposit 5000 -> balance 15000", isOk(r1) and dataOf(r1).get("balance") == 15000, r1)
    r2 = cust.call("withdraw", {"accountNo": accountNo, "amount": 2000})
    check("withdraw 2000 -> balance 13000", isOk(r2) and dataOf(r2).get("balance") == 13000, r2)
    r3 = cust.call("transfer", {"fromAccountNo": accountNo, "toAccountNo": saraNo, "amount": 3000})
    check("transfer 3000 to sara -> balance 10000", isOk(r3) and dataOf(r3).get("balance") == 10000, r3)
    check("customer balance is 10000", balanceOf(cust, accountNo) == 10000)
    check("sara's balance went up by 3000",
          saraStart is not None and balanceOf(b, saraNo) == saraStart + 3000)

    # 8. insufficient funds
    section("8. Insufficient funds")
    check("withdraw more than balance -> INSUFFICIENT_FUNDS",
          isErr(cust.call("withdraw", {"accountNo": accountNo, "amount": 1000000}), "INSUFFICIENT_FUNDS"))
    check("transfer more than balance -> INSUFFICIENT_FUNDS",
          isErr(cust.call("transfer", {"fromAccountNo": accountNo, "toAccountNo": saraNo, "amount": 1000000}),
                "INSUFFICIENT_FUNDS"))
    check("balance unchanged after failed attempts", balanceOf(cust, accountNo) == 10000)

    # 9. history
    section("9. History, newest first")
    txs = dataOf(cust.call("history", {"accountNo": accountNo})).get("transactions", [])
    check("history has three transactions", len(txs) == 3, txs)
    if len(txs) == 3:
        check("newest first (transfer, withdraw, deposit)",
              [x["type"] for x in txs] == ["transfer", "withdraw", "deposit"], txs)
        check("seq numbers descend", txs[0]["seq"] > txs[1]["seq"] > txs[2]["seq"])
        check("history rows have seq, type, from, to, amount, createdAt",
              all({"seq", "type", "from", "to", "amount", "createdAt"} <= set(x) for x in txs), txs[0])

    # 10. ownership
    section("10. Customer cannot see sara's account")
    check("viewBalance on sara's account -> ACCESS_DENIED",
          isErr(cust.call("viewBalance", {"accountNo": saraNo}), "ACCESS_DENIED"))
    check("history on sara's account -> ACCESS_DENIED",
          isErr(cust.call("history", {"accountNo": saraNo}), "ACCESS_DENIED"))

    # 11. role checks
    section("11. Role checks")
    check("teller deposit -> ACCESS_DENIED",
          isErr(t.call("deposit", {"accountNo": accountNo, "amount": 100}), "ACCESS_DENIED"))
    check("customer createUser -> ACCESS_DENIED",
          isErr(cust.call("createUser", {"username": f"x{suffix}", "password": "x", "role": "admin"}),
                "ACCESS_DENIED"))
    check("customer listUsers -> ACCESS_DENIED", isErr(cust.call("listUsers"), "ACCESS_DENIED"))
    check("customer viewAuditLog -> ACCESS_DENIED", isErr(cust.call("viewAuditLog", {"limit": 5}), "ACCESS_DENIED"))
    check("teller changeRole -> ACCESS_DENIED",
          isErr(t.call("changeRole", {"userId": tellerId, "role": "admin"}), "ACCESS_DENIED"))
    check("customer openAccount -> ACCESS_DENIED",
          isErr(cust.call("openAccount", {"username": f"y{suffix}", "password": "x",
                                          "cnic": "42101-1111111-1", "initialDeposit": 0}),
                "ACCESS_DENIED"))

    # 12. logout
    section("12. Actions after logout")
    oldToken = cust.token
    check("logout succeeds", isOk(cust.call("logout")))
    check("action after logout -> NOT_LOGGED_IN", isErr(cust.call("myAccounts", token=oldToken), "NOT_LOGGED_IN"))
    check("request with no session -> NOT_LOGGED_IN", isErr(cust.call("myAccounts", token=None), "NOT_LOGGED_IN"))
    t.call("logout")
    b.call("logout")

    # 13. audit log
    section("13. Audit log shows the requests above")
    r = a.call("viewAuditLog", {"limit": 1000})
    check("viewAuditLog returns entries", isOk(r) and "entries" in dataOf(r), r)
    entries = [e for e in dataOf(r).get("entries", []) if e["logId"] > startLogId]
    check("entries are newest first",
          all(entries[i]["logId"] > entries[i + 1]["logId"] for i in range(len(entries) - 1)))
    check("entries have userId, role, action, target, result, ts",
          bool(entries) and all({"logId", "userId", "role", "action", "target", "result", "ts"} <= set(e)
                                for e in entries))

    def logged(action, result, username=None, role=None):
        for e in entries:
            if e["action"] == action and e["result"] == result:
                if username is not None and e["target"] != username:
                    continue
                if role is not None and e["role"] != role:
                    continue
                return True
        return False

    expected = [
        ("login", "INVALID_LOGIN", "admin", None),
        ("login", "OK", tellerName, "teller"),
        ("login", "OK", custName, "customer"),
        ("createUser", "OK", tellerName, "admin"),
        ("createUser", "DUPLICATE_USER", tellerName, "admin"),
        ("listUsers", "OK", None, "admin"),
        ("changeRole", "OK", None, "admin"),
        ("openAccount", "OK", custName, "teller"),
        ("viewBalance", "OK", accountNo, "teller"),
        ("myAccounts", "OK", None, "customer"),
        ("deposit", "OK", accountNo, "customer"),
        ("withdraw", "OK", accountNo, "customer"),
        ("transfer", "OK", None, "customer"),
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
    for client in (a, b, t, cust):
        client.close()

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
