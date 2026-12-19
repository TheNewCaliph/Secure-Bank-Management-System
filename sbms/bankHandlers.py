"""Banking handlers (Stage 1, basic system). Owner: Shifa.

Implements the contract actions openAccount, myAccounts, viewBalance, deposit,
withdraw, transfer and history. Every handler is def name(session, data) and
returns {"ok": True, "data": {...}} or {"ok": False, "error": CODE}.

Each handler checks the caller's role first (ACCESS_DENIED), then validates the
input (BAD_REQUEST), then looks the account up (NOT_FOUND) and checks ownership
(ACCESS_DENIED) before touching any money.
"""

import functools
import re
import threading

try:
    import database
except ImportError:
    from . import database

# Whole rupees are plain integers; the cap keeps values far below SQLite's
# 64-bit integer limit so a huge amount can never overflow a balance.
MAX_AMOUNT = 10 ** 12

ACCOUNT_NO_RE = re.compile(r"[0-9]{10}")
CNIC_RE = re.compile(r"[0-9]{13}")  # 13 digits, no dashes

# database.applyTransaction does no checks, so "read balance, then apply" must
# not interleave between two client threads (that would allow a double spend).
_moneyLock = threading.Lock()


# ---------- helpers ----------

def ok(data=None):
    return {"ok": True, "data": data if data is not None else {}}


def fail(code):
    return {"ok": False, "error": code}


def requireRole(*roles):
    """Reject callers whose role is not allowed, and non-dict data."""

    def wrap(fn):
        @functools.wraps(fn)
        def inner(session, data):
            if not isinstance(session, dict) or "userId" not in session:
                return fail("NOT_LOGGED_IN")
            if session.get("role") not in roles:
                return fail("ACCESS_DENIED")
            if not isinstance(data, dict):
                return fail("BAD_REQUEST")
            return fn(session, data)

        return inner

    return wrap


def isAccountNo(value):
    return isinstance(value, str) and ACCOUNT_NO_RE.fullmatch(value) is not None


def isCnic(value):
    return isinstance(value, str) and CNIC_RE.fullmatch(value) is not None


def isAmount(value, minimum=1):
    # type() is int on purpose: True/False and floats are not whole rupees.
    return type(value) is int and minimum <= value <= MAX_AMOUNT


def isText(value, maxLen=100):
    return isinstance(value, str) and value.strip() != "" and len(value) <= maxLen


def ownsAccount(session, account):
    return account["userId"] == session["userId"]


# ---------- teller ----------

@requireRole("teller")
def openAccount(session, data):
    username = data.get("username")
    password = data.get("password")
    cnic = data.get("cnic")
    initialDeposit = data.get("initialDeposit")

    if not (isText(username) and isText(password) and isCnic(cnic)):
        return fail("BAD_REQUEST")
    if not isAmount(initialDeposit, minimum=0):
        return fail("BAD_REQUEST")

    username = username.strip()
    try:
        userId = database.createUser(username, password, "customer")
    except ValueError:
        return fail("DUPLICATE_USER")

    # The opening balance is set directly on the account (as seed.py does), so
    # it does not appear as a transaction in the customer's history.
    accountNo = database.createAccount(userId, cnic, initialDeposit)
    return ok({"userId": userId, "accountNo": accountNo})


# ---------- customer / teller ----------

@requireRole("customer")
def myAccounts(session, data):
    accounts = database.getAccountsForUser(session["userId"])
    return ok({
        "accounts": [
            {"accountNo": a["accountNo"], "balance": a["balance"]} for a in accounts
        ]
    })


@requireRole("customer", "teller")
def viewBalance(session, data):
    accountNo = data.get("accountNo")
    if not isAccountNo(accountNo):
        return fail("BAD_REQUEST")

    account = database.getAccountByNo(accountNo)
    if account is None:
        return fail("NOT_FOUND")
    # Tellers may view any balance; customers only their own.
    if session["role"] == "customer" and not ownsAccount(session, account):
        return fail("ACCESS_DENIED")
    return ok({"accountNo": account["accountNo"], "balance": account["balance"]})


# ---------- customer: money movement ----------

@requireRole("customer")
def deposit(session, data):
    accountNo = data.get("accountNo")
    amount = data.get("amount")
    if not isAccountNo(accountNo) or not isAmount(amount):
        return fail("BAD_REQUEST")

    with _moneyLock:
        account = database.getAccountByNo(accountNo)
        if account is None:
            return fail("NOT_FOUND")
        if not ownsAccount(session, account):
            return fail("ACCESS_DENIED")

        seq = database.applyTransaction("deposit", None, account["accountId"], amount)
        balance = database.getAccountByNo(accountNo)["balance"]
    return ok({"seq": seq, "balance": balance})


@requireRole("customer")
def withdraw(session, data):
    accountNo = data.get("accountNo")
    amount = data.get("amount")
    if not isAccountNo(accountNo) or not isAmount(amount):
        return fail("BAD_REQUEST")

    with _moneyLock:
        account = database.getAccountByNo(accountNo)
        if account is None:
            return fail("NOT_FOUND")
        if not ownsAccount(session, account):
            return fail("ACCESS_DENIED")
        if amount > account["balance"]:
            return fail("INSUFFICIENT_FUNDS")

        seq = database.applyTransaction("withdraw", account["accountId"], None, amount)
        balance = database.getAccountByNo(accountNo)["balance"]
    return ok({"seq": seq, "balance": balance})


@requireRole("customer")
def transfer(session, data):
    fromAccountNo = data.get("fromAccountNo")
    toAccountNo = data.get("toAccountNo")
    amount = data.get("amount")
    if not (isAccountNo(fromAccountNo) and isAccountNo(toAccountNo)):
        return fail("BAD_REQUEST")
    if not isAmount(amount) or fromAccountNo == toAccountNo:
        return fail("BAD_REQUEST")

    with _moneyLock:
        source = database.getAccountByNo(fromAccountNo)
        if source is None:
            return fail("NOT_FOUND")
        # Only the owner of the source account may move money out of it.
        if not ownsAccount(session, source):
            return fail("ACCESS_DENIED")
        destination = database.getAccountByNo(toAccountNo)
        if destination is None:
            return fail("NOT_FOUND")
        if amount > source["balance"]:
            return fail("INSUFFICIENT_FUNDS")

        seq = database.applyTransaction(
            "transfer", source["accountId"], destination["accountId"], amount
        )
        balance = database.getAccountByNo(fromAccountNo)["balance"]
    return ok({"seq": seq, "balance": balance})


@requireRole("customer")
def history(session, data):
    accountNo = data.get("accountNo")
    if not isAccountNo(accountNo):
        return fail("BAD_REQUEST")

    account = database.getAccountByNo(accountNo)
    if account is None:
        return fail("NOT_FOUND")
    if not ownsAccount(session, account):
        return fail("ACCESS_DENIED")

    transactions = [
        {
            "seq": t["seq"],
            "type": t["type"],
            "from": t["fromAccountNo"],  # None for a deposit
            "to": t["toAccountNo"],      # None for a withdrawal
            "amount": t["amount"],
            "createdAt": t["createdAt"],
        }
        for t in database.getTransactions(account["accountId"])
    ]
    return ok({"transactions": transactions})


bankHandlers = {
    "openAccount": openAccount,
    "myAccounts": myAccounts,
    "viewBalance": viewBalance,
    "deposit": deposit,
    "withdraw": withdraw,
    "transfer": transfer,
    "history": history,
}
