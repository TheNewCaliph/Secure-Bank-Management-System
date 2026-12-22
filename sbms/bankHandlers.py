"""Banking handlers (Stage 2, security controls). Owner: Shifa.

Implements the contract actions openAccount, myAccounts, viewBalance, deposit,
withdraw, transfer and history. Every handler is def name(session, data) and
returns {"ok": True, "data": {...}} or {"ok": False, "error": CODE}.

Each handler checks the caller's role first (ACCESS_DENIED), then validates the
input (BAD_REQUEST), then looks the account up (NOT_FOUND) and checks ownership
(ACCESS_DENIED) before verifying transfer signatures/OTPs or touching any money.
"""

from datetime import datetime, timedelta, timezone
import functools
import re
import threading

try:
    import database
    import security
except ImportError:
    from . import database
    from . import security

# Whole rupees are plain integers; the cap keeps values far below SQLite's
# 64-bit integer limit so a huge amount can never overflow a balance.
MAX_AMOUNT = 10 ** 12
LARGE_TRANSFER_LIMIT = 100000
MAX_SIGNATURE_AGE_SECONDS = 300

ACCOUNT_NO_RE = re.compile(r"[0-9]{10}")
CNIC_RE = re.compile(r"[0-9]{5}-?[0-9]{7}-?[0-9]")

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


def parseUtcIso(ts):
    """Parse a UTC ISO-8601 timestamp like 2026-12-20T10:15:00Z, or return None."""
    if not isinstance(ts, str) or "T" not in ts or ts != ts.strip():
        return None
    if not (ts.endswith("Z") or ts.endswith("+00:00") or ts.endswith("-00:00")):
        return None
    try:
        dt = datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith("Z") else ts)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        return None
    return dt


def buildSignedReceipt(accountId, seq, txType, fromNo, toNo, amount, balance):
    txRow = next(
        (t for t in database.getTransactions(accountId) if t["seq"] == seq),
        None,
    )
    createdAt = txRow["createdAt"] if txRow is not None else None
    receipt = {
        "seq": seq,
        "type": txType,
        "from": fromNo,
        "to": toNo,
        "amount": amount,
        "balance": balance,
        "createdAt": createdAt,
    }
    receiptSig = security.bankSign(security.canonical(receipt))
    return receipt, receiptSig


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

    otpSecret = security.newTotpSecret()
    database.setTotpSecret(userId, otpSecret)

    # The opening balance is set directly on the account (as seed.py does), so
    # it does not appear as a transaction in the customer's history.
    accountNo = database.createAccount(userId, cnic, initialDeposit)
    return ok({"userId": userId, "accountNo": accountNo, "otpSecret": otpSecret})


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
        receipt, receiptSig = buildSignedReceipt(
            account["accountId"], seq, "deposit", None, accountNo, amount, balance
        )
    return ok({"seq": seq, "balance": balance, "receipt": receipt, "receiptSig": receiptSig})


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
        receipt, receiptSig = buildSignedReceipt(
            account["accountId"], seq, "withdraw", accountNo, None, amount, balance
        )
    return ok({"seq": seq, "balance": balance, "receipt": receipt, "receiptSig": receiptSig})


@requireRole("customer")
def transfer(session, data):
    fromAccountNo = data.get("fromAccountNo")
    toAccountNo = data.get("toAccountNo")
    amount = data.get("amount")
    ts = data.get("ts")
    signature = data.get("signature")
    otp = data.get("otp")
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

        parsedTs = parseUtcIso(ts)
        if parsedTs is None or not isinstance(signature, str) or not signature:
            return fail("BAD_SIGNATURE")
        if abs((datetime.now(timezone.utc) - parsedTs).total_seconds()) > MAX_SIGNATURE_AGE_SECONDS:
            return fail("BAD_SIGNATURE")
        user = database.getUserById(session["userId"])
        publicKey = user.get("publicKey") if isinstance(user, dict) else None
        if not isinstance(publicKey, str) or not publicKey.strip():
            return fail("BAD_SIGNATURE")
        signedPayload = security.canonical({
            "from": fromAccountNo,
            "to": toAccountNo,
            "amount": amount,
            "ts": ts,
        })
        if not security.verifyWith(publicKey, signedPayload, signature):
            return fail("BAD_SIGNATURE")

        if amount > LARGE_TRANSFER_LIMIT:
            if otp is None or (isinstance(otp, str) and otp.strip() == ""):
                return fail("OTP_REQUIRED")
            if not isinstance(otp, str) or not security.checkTotp(user.get("totpSecret"), otp):
                return fail("INVALID_OTP")

        if amount > source["balance"]:
            return fail("INSUFFICIENT_FUNDS")

        seq = database.applyTransaction(
            "transfer", source["accountId"], destination["accountId"], amount
        )
        balance = database.getAccountByNo(fromAccountNo)["balance"]
        receipt, receiptSig = buildSignedReceipt(
            source["accountId"], seq, "transfer", fromAccountNo, toAccountNo, amount, balance
        )
    return ok({"seq": seq, "balance": balance, "receipt": receipt, "receiptSig": receiptSig})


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
