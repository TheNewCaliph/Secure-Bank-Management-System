"""SBMS console client (owner: Laibah Ansari) - Stage 1: basic system.

Menus for customer, teller and admin. Every action in the contract is
reachable. All network traffic goes through ONE function: request().

Run:
    python client.py                  talk to the server on 127.0.0.1:5050
    python client.py --mock           no server needed (canned responses)
    python client.py --host 10.0.0.5  server on another machine
    python client.py --wire           also print every message on the wire
                                      (handy for the Wireshark comparison)
"""
import argparse
import getpass
import json
import os
import socket
import sys

from protocol import sendMsg, recvMsg

HOST = "127.0.0.1"
PORT = 5050
mockMode = False      # True = canned responses, no server needed
showWire = False      # True = print each request/response as JSON

sock = None           # one connection, kept open for the whole run
session = None        # session token given by the server after login
user = {}             # {"username": ..., "role": ...} of whoever is logged in

# --------------------------------------------------------------------------
# Look and feel
# --------------------------------------------------------------------------
if os.name == "nt":
    os.system("")     # lets Windows 10+ consoles understand colour codes
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


def good(t): return paint(t, "32")
def bad(t): return paint(t, "31")
def info(t): return paint(t, "36")
def bold(t): return paint(t, "1")
def dim(t): return paint(t, "2")


def money(n):
    return f"Rs {int(n):,}"


def banner(title):
    line = "=" * 46
    print(f"\n{info(line)}\n  {bold(title)}\n{info(line)}")


def table(headers, rows):
    """Print a simple aligned table."""
    rows = [["-" if c is None else str(c) for c in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in rows])
              for i, h in enumerate(headers)]
    print("  " + "  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    print("  " + "  ".join("-" * w for w in widths))
    for r in rows:
        print("  " + "  ".join(c.ljust(w) for c, w in zip(r, widths)))


# --------------------------------------------------------------------------
# Plain-words errors (codes come from the shared contract)
# --------------------------------------------------------------------------
ERROR_TEXT = {
    "BAD_REQUEST": "The request was not valid. Check what you typed and try again.",
    "NOT_LOGGED_IN": "You are not logged in (or your session ended). Please log in again.",
    "ACCESS_DENIED": "You are not allowed to do that.",
    "INVALID_LOGIN": "Wrong username or password.",
    "NOT_FOUND": "That account or user was not found.",
    "INSUFFICIENT_FUNDS": "There is not enough money in the account for that.",
    "DUPLICATE_USER": "That username is already taken.",
}


class NetworkError(Exception):
    """The server could not be reached or the connection dropped."""


# --------------------------------------------------------------------------
# The only network function
# --------------------------------------------------------------------------
MOCK_ROLES = {"admin": "admin", "teller1": "teller"}


def mockResponse(action, data):
    """Canned answers taken from the Actions table in the work plan."""
    def ok(d=None):
        return {"ok": True, "data": d or {}}
    if action == "login":
        if data.get("username") == "bad":
            return {"ok": False, "error": "INVALID_LOGIN"}
        role = MOCK_ROLES.get(data.get("username"), "customer")
        return ok({"userId": 3, "role": role, "session": "mock-token"})
    amount = int(data.get("amount", 0) or 0)
    canned = {
        "logout": ok(),
        "createUser": ok({"userId": 7}),
        "listUsers": ok({"users": [
            {"userId": 1, "username": "admin", "role": "admin"},
            {"userId": 2, "username": "teller1", "role": "teller"},
            {"userId": 3, "username": "ali", "role": "customer"},
            {"userId": 4, "username": "sara", "role": "customer"}]}),
        "changeRole": ok(),
        "viewAuditLog": ok({"entries": [
            {"logId": 2, "userId": 3, "role": "customer", "action": "deposit",
             "target": "1234567890", "result": "ok", "ts": "2026-12-19 10:01:00"},
            {"logId": 1, "userId": 1, "role": "admin", "action": "login",
             "target": None, "result": "ok", "ts": "2026-12-19 10:00:00"}]}),
        "openAccount": ok({"userId": 5, "accountNo": "1122334455"}),
        "myAccounts": ok({"accounts": [
            {"accountNo": "1234567890", "balance": 50000}]}),
        "viewBalance": ok({"accountNo": data.get("accountNo", "1234567890"),
                           "balance": 50000}),
        "deposit": ok({"seq": 11, "balance": 50000 + amount}),
        "withdraw": ok({"seq": 12, "balance": 50000 - amount}),
        "transfer": ok({"seq": 13, "balance": 50000 - amount}),
        "history": ok({"transactions": [
            {"seq": 13, "type": "transfer", "from": "1234567890",
             "to": "0987654321", "amount": 500, "createdAt": "2026-12-19 10:05:00"},
            {"seq": 12, "type": "withdraw", "from": "1234567890", "to": None,
             "amount": 1000, "createdAt": "2026-12-19 10:03:00"},
            {"seq": 11, "type": "deposit", "from": None, "to": "1234567890",
             "amount": 2000, "createdAt": "2026-12-19 10:01:00"}]}),
    }
    return canned.get(action, {"ok": False, "error": "BAD_REQUEST"})


def request(action, data=None):
    """Send one request and return the server's reply dict.

    Raises NetworkError if the server cannot be reached."""
    global sock
    data = data or {}
    msg = {"action": action, "session": session, "data": data}
    if showWire:
        print(dim(f"  [wire >>] {json.dumps(msg)}"))
    if mockMode:
        reply = mockResponse(action, data)
    else:
        try:
            if sock is None:
                sock = socket.create_connection((HOST, PORT), timeout=10)
                sock.settimeout(30)
            sendMsg(sock, msg)
            reply = recvMsg(sock)
        except (OSError, ValueError) as exc:     # ConnectionError is an OSError
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            sock = None
            raise NetworkError(str(exc))
    if showWire:
        print(dim(f"  [wire <<] {json.dumps(reply)}"))
    return reply


def call(action, data=None):
    """request() + error handling. Returns the reply's data dict, or None
    after printing a plain-words error."""
    global session, user
    reply = request(action, data)
    if reply.get("ok"):
        return reply.get("data", {})
    code = reply.get("error", "BAD_REQUEST")
    print(bad("  x " + ERROR_TEXT.get(code, f"Something went wrong ({code}).")))
    if code == "NOT_LOGGED_IN":          # session expired: back to login screen
        session, user = None, {}
    return None


# --------------------------------------------------------------------------
# Input helpers
# --------------------------------------------------------------------------
class Cancelled(Exception):
    """Raised when the user types 'q' to back out of a prompt."""


def ask(prompt, secret=False):
    text = f"  {prompt} (q = cancel): "
    value = getpass.getpass(text) if secret else input(text)
    value = value.strip()
    if value.lower() == "q":
        raise Cancelled()
    return value


def askNonEmpty(prompt, secret=False):
    while True:
        value = ask(prompt, secret)
        if value:
            return value
        print(bad("  x This cannot be empty."))


def askInt(prompt, minimum=1):
    while True:
        value = ask(prompt)
        if value.isdigit() and int(value) >= minimum:
            return int(value)
        print(bad(f"  x Enter a whole number, {minimum} or more."))


def askAccountNo(prompt="Account number (10 digits)"):
    while True:
        value = ask(prompt)
        if value.isdigit() and len(value) == 10:
            return value
        print(bad("  x An account number is exactly 10 digits."))


def askRole():
    while True:
        value = ask("Role (customer / teller / admin)").lower()
        if value in ("customer", "teller", "admin"):
            return value
        print(bad("  x Choose customer, teller or admin."))


def askCnic():
    """Accepts 13 digits with or without dashes; sends 12345-1234567-1."""
    while True:
        value = ask("CNIC (13 digits, dashes allowed)").replace("-", "")
        if value.isdigit() and len(value) == 13:
            return f"{value[:5]}-{value[5:12]}-{value[12]}"
        print(bad("  x A CNIC has 13 digits."))


def confirm(question):
    return input(f"  {question} [y/N]: ").strip().lower() == "y"


def pickAccount():
    """Choose an account. Customers get their own accounts as shortcuts, but
    can also type any 10-digit number (the server decides if that is allowed,
    which is what the access-denied demos rely on)."""
    data = call("myAccounts")
    accounts = data.get("accounts", []) if data else []
    if not accounts:
        return askAccountNo()
    for i, a in enumerate(accounts, 1):
        print(f"  {i}. {a['accountNo']}  ({money(a['balance'])})")
    hint = "Enter = 1" if len(accounts) > 1 else "Enter = this account"
    while True:
        choice = ask(f"Pick a number from the list or type another account no ({hint})")
        if choice == "":
            return accounts[0]["accountNo"]
        if choice.isdigit() and 1 <= int(choice) <= len(accounts):
            return accounts[int(choice) - 1]["accountNo"]
        if choice.isdigit() and len(choice) == 10:
            return choice
        print(bad("  x Pick a listed number or type a 10-digit account number."))


# --------------------------------------------------------------------------
# Customer actions
# --------------------------------------------------------------------------
def doMyAccounts():
    data = call("myAccounts")
    if data is None:
        return
    accounts = data.get("accounts", [])
    if not accounts:
        print("  You have no accounts yet. Ask a teller to open one.")
        return
    table(["Account no", "Balance"],
          [[a["accountNo"], money(a["balance"])] for a in accounts])


def doViewBalance():
    acct = pickAccount()
    data = call("viewBalance", {"accountNo": acct})
    if data:
        print(good(f"  Balance of {data['accountNo']}: {money(data['balance'])}"))


def doDeposit():
    acct = pickAccount()
    amount = askInt("Amount to deposit (Rs)")
    data = call("deposit", {"accountNo": acct, "amount": amount})
    if data:
        print(good(f"  Deposited {money(amount)}. New balance: "
                   f"{money(data['balance'])}  (transaction #{data['seq']})"))


def doWithdraw():
    acct = pickAccount()
    amount = askInt("Amount to withdraw (Rs)")
    data = call("withdraw", {"accountNo": acct, "amount": amount})
    if data:
        print(good(f"  Withdrew {money(amount)}. New balance: "
                   f"{money(data['balance'])}  (transaction #{data['seq']})"))


def doTransfer():
    src = pickAccount()
    dst = askAccountNo("Send to account number (10 digits)")
    if dst == src:
        print(bad("  x Source and destination are the same account."))
        return
    amount = askInt("Amount to transfer (Rs)")
    if not confirm(f"Send {money(amount)} from {src} to {dst}?"):
        print("  Transfer cancelled.")
        return
    data = call("transfer", {"fromAccountNo": src, "toAccountNo": dst,
                             "amount": amount})
    if data:
        print(good(f"  Transferred {money(amount)}. Your new balance: "
                   f"{money(data['balance'])}  (transaction #{data['seq']})"))


def doHistory():
    acct = pickAccount()
    data = call("history", {"accountNo": acct})
    if data is None:
        return
    txs = data.get("transactions", [])
    if not txs:
        print("  No transactions yet.")
        return
    rows = []
    for t in txs:                       # server sends newest first
        dstNo = t.get("to", t.get("toAccountNo"))
        incoming = t["type"] == "deposit" or (
            t["type"] == "transfer" and dstNo == acct)
        sign = "+" if incoming else "-"
        src = t.get("from", t.get("fromAccountNo"))
        dst = t.get("to", t.get("toAccountNo"))
        rows.append([t["seq"], t["type"], src, dst,
                     f"{sign}{t['amount']:,}", t["createdAt"]])
    table(["#", "Type", "From", "To", "Amount (Rs)", "When"], rows)


# --------------------------------------------------------------------------
# Teller actions
# --------------------------------------------------------------------------
def doOpenAccount():
    username = askNonEmpty("New customer's username")
    password = askNonEmpty("Temporary password", secret=True)
    cnic = askCnic()
    deposit = askInt("Initial deposit (Rs, 0 allowed)", minimum=0)
    data = call("openAccount", {"username": username, "password": password,
                                "cnic": cnic, "initialDeposit": deposit})
    if data:
        print(good(f"  Account opened for {username}."))
        print(f"  User id: {data['userId']}   "
              f"Account number: {bold(data['accountNo'])}")


def doTellerBalance():
    acct = askAccountNo()
    data = call("viewBalance", {"accountNo": acct})
    if data:
        print(good(f"  Balance of {data['accountNo']}: {money(data['balance'])}"))


# --------------------------------------------------------------------------
# Admin actions
# --------------------------------------------------------------------------
def doCreateUser():
    username = askNonEmpty("New username")
    password = askNonEmpty("Password", secret=True)
    role = askRole()
    data = call("createUser", {"username": username, "password": password,
                               "role": role})
    if data:
        print(good(f"  Created {role} '{username}' with user id {data['userId']}."))


def doListUsers():
    data = call("listUsers")
    if data is None:
        return
    table(["User id", "Username", "Role"],
          [[u["userId"], u["username"], u["role"]] for u in data.get("users", [])])


def doChangeRole():
    userId = askInt("User id to change")
    role = askRole()
    if call("changeRole", {"userId": userId, "role": role}) is not None:
        print(good(f"  User {userId} is now a {role}."))


def doAuditLog():
    limit = askInt("How many recent entries (e.g. 20)")
    data = call("viewAuditLog", {"limit": limit})
    if data is None:
        return
    entries = data.get("entries", [])
    if not entries:
        print("  The audit log is empty.")
        return
    table(["Log", "When", "User", "Role", "Action", "Target", "Result"],
          [[e["logId"], e["ts"], e["userId"], e["role"], e["action"],
            e["target"], e["result"]] for e in entries])


# --------------------------------------------------------------------------
# Menus
# --------------------------------------------------------------------------
MENUS = {
    "customer": [("My accounts", doMyAccounts), ("Check balance", doViewBalance),
                 ("Deposit", doDeposit), ("Withdraw", doWithdraw),
                 ("Transfer", doTransfer), ("Transaction history", doHistory)],
    "teller": [("Open a customer account", doOpenAccount),
               ("View a customer's balance", doTellerBalance)],
    "admin": [("Create user", doCreateUser), ("List users", doListUsers),
              ("Change a user's role", doChangeRole),
              ("View audit log", doAuditLog)],
}


def loginScreen():
    """Returns False if the user chose to quit."""
    global session, user
    banner("Secure Bank Management System")
    print("  1. Log in")
    print("  0. Exit")
    choice = input("  Choose: ").strip()
    if choice == "0":
        return False
    if choice != "1":
        print(bad("  x Please type 1 or 0."))
        return True
    try:
        username = askNonEmpty("Username")
        password = askNonEmpty("Password", secret=True)
    except Cancelled:
        return True
    data = call("login", {"username": username, "password": password})
    if data:
        session = data.get("session")
        user = {"username": username, "role": data["role"]}
        print(good(f"\n  Welcome, {username}! (role: {data['role']})"))
    return True


def roleMenu():
    global session, user
    role = user["role"]
    items = MENUS.get(role, [])
    banner(f"{role.capitalize()} menu - {user['username']}")
    for i, (label, _) in enumerate(items, 1):
        print(f"  {i}. {label}")
    print("  0. Log out")
    choice = input("  Choose: ").strip()
    if choice == "0":
        try:
            request("logout")
        except NetworkError:
            pass                        # leaving anyway
        session, user = None, {}
        print(good("  Logged out."))
        return
    if not (choice.isdigit() and 1 <= int(choice) <= len(items)):
        print(bad("  x Please choose one of the numbers shown."))
        return
    try:
        items[int(choice) - 1][1]()
    except Cancelled:
        print("  Cancelled.")


def main():
    global HOST, PORT, mockMode, showWire
    parser = argparse.ArgumentParser(description="SBMS console client")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--mock", action="store_true",
                        help="use canned responses, no server needed")
    parser.add_argument("--wire", action="store_true",
                        help="print every message sent and received")
    args = parser.parse_args()
    HOST, PORT, mockMode, showWire = args.host, args.port, args.mock, args.wire
    if mockMode:
        print(dim("  (mock mode: no server, canned responses; log in as "
                  "admin, teller1 or anything else = customer)"))
    try:
        while True:
            try:
                if session is None:
                    if not loginScreen():
                        break
                else:
                    roleMenu()
            except NetworkError as exc:
                print(bad(f"  x Cannot reach the bank server at {HOST}:{PORT} "
                          f"({exc}). Is server.py running?"))
    except (KeyboardInterrupt, EOFError):
        print("\n  Goodbye.")
    if sock is not None:
        sock.close()


if __name__ == "__main__":
    main()
