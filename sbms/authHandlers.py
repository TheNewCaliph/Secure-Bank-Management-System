"""SBMS login and admin handlers (Stage 2, security controls).

Actions: login, logout, createUser, listUsers, changeRole, viewAuditLog,
registerKey. Each handler is def name(session, data) and returns
{"ok": True, "data": {...}} or {"ok": False, "error": "<CODE>"}.

Stage 2 adds on top of Stage 1:
  * bcrypt password hashes (security.hashPassword / checkPassword)
  * TOTP code at login (OTP_REQUIRED / INVALID_OTP)
  * lockout: 5 failed logins lock the account for 15 minutes (ACCOUNT_LOCKED)
  * security alerts for the account owner, delivered and marked read at next login
  * registerKey: stores the user's RSA public key for transfer signatures
"""

from datetime import datetime, timezone

try:
    import database
    import security
except ImportError:
    from . import database
    from . import security

ROLES = ("customer", "teller", "admin")
DEFAULT_AUDIT_LIMIT = 100
MAX_AUDIT_LIMIT = 1000

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
MAX_PUBLIC_KEY_CHARS = 4096

_dummyHash = None


def ok(data=None):
    return {"ok": True, "data": data if data is not None else {}}


def fail(code):
    return {"ok": False, "error": code}


def isNonEmptyStr(value):
    return isinstance(value, str) and value.strip() != ""


def isInt(value):
    # bool is a subclass of int in Python; reject True/False explicitly.
    return isinstance(value, int) and not isinstance(value, bool)


def requireAdmin(session):
    """Return an error response if the caller is not a logged-in admin, else None."""
    if not isinstance(session, dict):
        return fail("NOT_LOGGED_IN")
    if session.get("role") != "admin":
        return fail("ACCESS_DENIED")
    return None


# ---------- login helpers ----------

def burnPasswordTime(password):
    """Unknown usernames still pay for one bcrypt check, so response time does
    not reveal whether a username exists."""
    global _dummyHash
    if _dummyHash is None:
        _dummyHash = security.hashPassword("sbms-timing-dummy")
    security.checkPassword(password, _dummyHash)


def isLocked(user):
    """True if the user's lockedUntil time (UTC) is still in the future."""
    value = user.get("lockedUntil")
    if not value:
        return False
    try:
        until = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        # An unreadable lock time must not unlock the account.
        return True
    if until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return until > datetime.now(timezone.utc)


def failedAttempt(user, reason, errorCode):
    """Count a failed login, alert the owner, lock at the limit. Returns the response."""
    userId = user["userId"]
    database.addAlert(userId, f"Failed login attempt: {reason}.")
    count = database.recordFailedLogin(userId)
    if count >= MAX_FAILED_LOGINS:
        database.lockUser(userId, LOCKOUT_MINUTES)
        database.resetFailedLogins(userId)  # counter starts fresh once the lock ends
        database.addAlert(
            userId,
            f"Account locked for {LOCKOUT_MINUTES} minutes after "
            f"{MAX_FAILED_LOGINS} failed login attempts.",
        )
        return fail("ACCOUNT_LOCKED")
    return fail(errorCode)


# ---------- login / logout ----------

def login(session, data):
    """Any caller. data: username, password, otp. Returns userId, role, alerts
    (server adds session)."""
    username = data.get("username")
    password = data.get("password")
    otp = data.get("otp")
    if not isNonEmptyStr(username) or not isinstance(password, str):
        return fail("BAD_REQUEST")
    if otp is not None and not isinstance(otp, str):
        return fail("BAD_REQUEST")

    user = database.getUserByUsername(username)
    if user is None:
        burnPasswordTime(password)
        return fail("INVALID_LOGIN")

    # Locked accounts refuse every attempt, even with the right password and code.
    if isLocked(user):
        return fail("ACCOUNT_LOCKED")

    if not security.checkPassword(password, user["password"]):
        return failedAttempt(user, "wrong password", "INVALID_LOGIN")

    otp = (otp or "").strip()
    if otp == "":
        return fail("OTP_REQUIRED")  # no code sent: not counted as a failure

    secret = user.get("totpSecret")
    if not secret:
        print(f"[auth] user '{username}' has no TOTP secret; refusing login")
        return fail("INVALID_LOGIN")
    if not security.checkTotp(secret, otp):
        return failedAttempt(user, "wrong or expired one-time code", "INVALID_OTP")

    database.resetFailedLogins(user["userId"])
    alerts = [
        {"message": a["message"], "createdAt": a["createdAt"]}
        for a in database.popAlerts(user["userId"])
    ]
    return ok({"userId": user["userId"], "role": user["role"], "alerts": alerts})


def logout(session, data):
    """Any logged-in user. The server deletes the session token."""
    if not isinstance(session, dict):
        return fail("NOT_LOGGED_IN")
    return ok()


# ---------- admin actions ----------

def createUser(session, data):
    """Admin only. data: username, password, role. Returns userId, otpSecret
    (shown once, for the authenticator app)."""
    denied = requireAdmin(session)
    if denied:
        return denied

    username = data.get("username")
    password = data.get("password")
    role = data.get("role")
    if not isNonEmptyStr(username) or not isNonEmptyStr(password) or role not in ROLES:
        return fail("BAD_REQUEST")

    try:
        userId = database.createUser(username, security.hashPassword(password), role)
    except ValueError:
        return fail("DUPLICATE_USER")

    otpSecret = security.newTotpSecret()
    database.setTotpSecret(userId, otpSecret)
    return ok({"userId": userId, "otpSecret": otpSecret})


def listUsers(session, data):
    """Admin only. Returns users: list of userId, username, role."""
    denied = requireAdmin(session)
    if denied:
        return denied
    users = [
        {"userId": u["userId"], "username": u["username"], "role": u["role"]}
        for u in database.listUsers()
    ]
    return ok({"users": users})


def changeRole(session, data):
    """Admin only. data: userId, role."""
    denied = requireAdmin(session)
    if denied:
        return denied

    userId = data.get("userId")
    role = data.get("role")
    if not isInt(userId) or role not in ROLES:
        return fail("BAD_REQUEST")

    if not database.setRole(userId, role):
        return fail("NOT_FOUND")
    return ok()


def viewAuditLog(session, data):
    """Admin only. data: limit (optional, default 100, max 1000). Returns entries."""
    denied = requireAdmin(session)
    if denied:
        return denied

    limit = data.get("limit")
    if limit is None:
        limit = DEFAULT_AUDIT_LIMIT
    if not isInt(limit) or limit < 1:
        return fail("BAD_REQUEST")
    limit = min(limit, MAX_AUDIT_LIMIT)

    return ok({"entries": database.getAuditLog(limit)})


# ---------- key registration ----------

def isValidPublicKeyPem(pem):
    """True if pem is a PEM RSA public key of at least 2048 bits."""
    if not isinstance(pem, str) or not pem.strip() or len(pem) > MAX_PUBLIC_KEY_CHARS:
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        key = load_pem_public_key(pem.encode("utf-8"))
    except Exception:
        return False
    return isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048


def registerKey(session, data):
    """Any logged-in user. data: publicKey (PEM text). Replaces the stored key."""
    if not isinstance(session, dict):
        return fail("NOT_LOGGED_IN")
    publicKey = data.get("publicKey")
    if not isValidPublicKeyPem(publicKey):
        return fail("BAD_REQUEST")
    database.setPublicKey(session["userId"], publicKey)
    return ok()


authHandlers = {
    "login": login,
    "logout": logout,
    "createUser": createUser,
    "listUsers": listUsers,
    "changeRole": changeRole,
    "viewAuditLog": viewAuditLog,
    "registerKey": registerKey,
}
