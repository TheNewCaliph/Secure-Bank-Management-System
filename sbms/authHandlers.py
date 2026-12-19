"""SBMS login and admin handlers (Stage 1, basic system).

Actions: login, logout, createUser, listUsers, changeRole, viewAuditLog.
Each handler is def name(session, data) and returns {"ok": True, "data": {...}}
or {"ok": False, "error": "<CODE>"} as defined in the work plan contract.
Passwords are plain text at this stage on purpose; the login-security phase
replaces them with bcrypt hashes.
"""

import hmac

try:
    import database
except ImportError:
    from . import database

ROLES = ("customer", "teller", "admin")
DEFAULT_AUDIT_LIMIT = 100
MAX_AUDIT_LIMIT = 1000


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


# ---------- login / logout ----------

def login(session, data):
    """Any caller. data: username, password. Returns userId, role (server adds session)."""
    username = data.get("username")
    password = data.get("password")
    if not isNonEmptyStr(username) or not isinstance(password, str):
        return fail("BAD_REQUEST")

    user = database.getUserByUsername(username)
    # Same error for unknown user and wrong password so usernames cannot be probed.
    if user is None:
        return fail("INVALID_LOGIN")
    if not hmac.compare_digest(user["password"].encode("utf-8"), password.encode("utf-8")):
        return fail("INVALID_LOGIN")
    return ok({"userId": user["userId"], "role": user["role"]})


def logout(session, data):
    """Any logged-in user. The server deletes the session token."""
    if not isinstance(session, dict):
        return fail("NOT_LOGGED_IN")
    return ok()


# ---------- admin actions ----------

def createUser(session, data):
    """Admin only. data: username, password, role. Returns userId."""
    denied = requireAdmin(session)
    if denied:
        return denied

    username = data.get("username")
    password = data.get("password")
    role = data.get("role")
    if not isNonEmptyStr(username) or not isNonEmptyStr(password) or role not in ROLES:
        return fail("BAD_REQUEST")

    try:
        userId = database.createUser(username, password, role)
    except ValueError:
        return fail("DUPLICATE_USER")
    return ok({"userId": userId})


def listUsers(session, data):
    """Admin only. Returns users: list of userId, username, role."""
    denied = requireAdmin(session)
    if denied:
        return denied
    return ok({"users": database.listUsers()})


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


authHandlers = {
    "login": login,
    "logout": logout,
    "createUser": createUser,
    "listUsers": listUsers,
    "changeRole": changeRole,
    "viewAuditLog": viewAuditLog,
}
