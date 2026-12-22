"""SBMS socket server.

Listens on 0.0.0.0:5050, serves each client in its own thread, creates and
checks sessions, enforces role-based access control (ALLOWED_ROLES), alerts
account owners on ACCESS_DENIED, routes actions to handlers and writes one
audit row per request.
"""

import argparse
import importlib
import secrets
import socket
import threading
import traceback

try:
    import database
    import security
    from protocol import sendMsg, recvMsg, sendSecure, recvSecure
except ImportError:
    from . import database
    from . import security
    from .protocol import sendMsg, recvMsg, sendSecure, recvSecure

HOST = "0.0.0.0"
PORT = 5050
SECURE_CHANNEL = False

ERROR_CODES = {
    "BAD_REQUEST",
    "NOT_LOGGED_IN",
    "ACCESS_DENIED",
    "INVALID_LOGIN",
    "NOT_FOUND",
    "INSUFFICIENT_FUNDS",
    "DUPLICATE_USER",
    "OTP_REQUIRED",
    "INVALID_OTP",
    "ACCOUNT_LOCKED",
    "BAD_SIGNATURE",
}

ALLOWED_ROLES = {
    "logout": {"customer", "teller", "admin"},
    "registerKey": {"customer", "teller", "admin"},
    "createUser": {"admin"},
    "listUsers": {"admin"},
    "changeRole": {"admin"},
    "viewAuditLog": {"admin"},
    "openAccount": {"teller"},
    "viewBalance": {"customer", "teller"},
    "myAccounts": {"customer"},
    "deposit": {"customer"},
    "withdraw": {"customer"},
    "transfer": {"customer"},
    "history": {"customer"},
}

# token -> {"userId": int, "role": str}
sessions = {}
sessionsLock = threading.Lock()


def fail(code):
    return {"ok": False, "error": code}


def importModule(name):
    try:
        return importlib.import_module(name)
    except ImportError:
        if not __package__:
            raise
        return importlib.import_module(f".{name}", __package__)


def loadHandlers():
    """Merge bankHandlers and authHandlers. A missing or broken file is skipped
    with a warning so the server still starts before integration."""
    handlers = {}
    for name in ("bankHandlers", "authHandlers"):
        try:
            table = getattr(importModule(name), name)
            if not isinstance(table, dict):
                raise TypeError(f"{name} is not a dict")
            handlers.update(table)
        except Exception as exc:
            print(f"[server] WARNING: {name} not loaded ({exc!r}); its actions return BAD_REQUEST")
    return handlers


handlers = loadHandlers()


# ---------- sessions ----------

def createSession(userId, role):
    token = secrets.token_hex(16)
    with sessionsLock:
        sessions[token] = {"userId": userId, "role": role}
    return token


def getSession(token):
    if not isinstance(token, str):
        return None
    with sessionsLock:
        session = sessions.get(token)
        return dict(session) if session else None


def deleteSession(token):
    with sessionsLock:
        sessions.pop(token, None)


def updateSessionRoles(userId, role):
    """After changeRole, live sessions of that user get the new role."""
    with sessionsLock:
        for session in sessions.values():
            if session["userId"] == userId:
                session["role"] = role


# ---------- audit ----------

def auditTarget(action, data):
    """Short description of what the request acted on. Never includes passwords."""
    if not isinstance(data, dict):
        return None
    if action == "transfer":
        return f"{data.get('fromAccountNo')}->{data.get('toAccountNo')}"
    for key in ("accountNo", "username", "userId"):
        if data.get(key) is not None:
            return str(data[key])
    return None


def writeAudit(userId, role, action, target, result):
    try:
        database.addAudit(userId, role, action, target, result)
    except Exception as exc:
        print(f"[server] audit write failed: {exc!r}")


def alertDeniedAccess(session, action, data):
    """Notify the account owner when another user gets ACCESS_DENIED on their account."""
    try:
        if not hasattr(database, "addAlert") or not isinstance(data, dict):
            return
        accountNo = data.get("accountNo") or data.get("fromAccountNo")
        if not isinstance(accountNo, str) or not accountNo:
            return
        account = database.getAccountByNo(accountNo)
        if not isinstance(account, dict):
            return
        ownerUserId = account.get("userId")
        callerUserId = session.get("userId") if isinstance(session, dict) else None
        if ownerUserId is None or ownerUserId == callerUserId:
            return
        callerLabel = str(callerUserId) if callerUserId is not None else "unknown"
        if callerUserId is not None and hasattr(database, "getUserById"):
            caller = database.getUserById(callerUserId)
            if isinstance(caller, dict) and caller.get("username"):
                callerLabel = caller["username"]
        callerRole = session.get("role", "unknown") if isinstance(session, dict) else "unknown"
        message = f"Denied {action} on your account {accountNo} by user {callerLabel} ({callerRole})"
        database.addAlert(ownerUserId, message)
    except Exception as exc:
        print(f"[server] alert write failed: {exc!r}")


# ---------- dispatch ----------

def callHandler(action, session, data):
    """Run a handler and make sure what comes back fits the contract."""
    try:
        resp = handlers[action](session, data)
    except Exception:
        print(f"[server] handler '{action}' raised:\n{traceback.format_exc()}")
        return fail("BAD_REQUEST")
    if not isinstance(resp, dict) or not isinstance(resp.get("ok"), bool):
        print(f"[server] handler '{action}' returned an invalid response: {resp!r}")
        return fail("BAD_REQUEST")
    if resp["ok"]:
        if not isinstance(resp.get("data"), dict):
            resp = {"ok": True, "data": {}}
        return resp
    if resp.get("error") not in ERROR_CODES:
        print(f"[server] handler '{action}' returned unknown error {resp.get('error')!r}")
        return fail("BAD_REQUEST")
    return {"ok": False, "error": resp["error"]}


def handleRequest(req):
    """Process one request dict and return the response dict. Writes one audit row."""
    action = req.get("action") if isinstance(req, dict) else None
    token = req.get("session") if isinstance(req, dict) else None
    data = req.get("data") if isinstance(req, dict) else None
    if data is None:
        data = {}

    session = getSession(token)
    auditUser = session["userId"] if session else None
    auditRole = session["role"] if session else None
    auditAction = action if isinstance(action, str) and action else "<invalid>"

    if not isinstance(req, dict) or not isinstance(action, str) or not isinstance(data, dict):
        resp = fail("BAD_REQUEST")
    elif action == "login":
        resp = doLogin(data)
        if resp["ok"]:
            auditUser, auditRole = resp["data"]["userId"], resp["data"]["role"]
    elif session is None:
        resp = fail("NOT_LOGGED_IN")
    elif action not in ALLOWED_ROLES:
        resp = fail("BAD_REQUEST")
    elif session.get("role") not in ALLOWED_ROLES[action]:
        resp = fail("ACCESS_DENIED")
    elif action == "logout":
        resp = callHandler(action, session, data) if action in handlers else {"ok": True, "data": {}}
        if resp["ok"]:
            deleteSession(token)
    elif action not in handlers:
        resp = fail("BAD_REQUEST")
    else:
        resp = callHandler(action, session, data)
        if resp["ok"] and action == "changeRole":
            updateSessionRoles(data.get("userId"), data.get("role"))

    if not resp["ok"] and resp.get("error") == "ACCESS_DENIED":
        alertDeniedAccess(session, action, data)

    target = auditTarget(action, data) if isinstance(data, dict) else None
    writeAudit(auditUser, auditRole, auditAction, target, "OK" if resp["ok"] else resp["error"])
    return resp


def doLogin(data):
    if "login" not in handlers:
        return fail("BAD_REQUEST")
    resp = callHandler("login", None, data)
    if not resp["ok"]:
        return resp
    userId, role = resp["data"].get("userId"), resp["data"].get("role")
    if userId is None or role not in ("customer", "teller", "admin"):
        print(f"[server] login handler returned no userId/role: {resp!r}")
        return fail("BAD_REQUEST")
    resp["data"]["session"] = createSession(userId, role)
    return resp


# ---------- networking ----------

def acceptSecureHello(conn):
    """Read and unwrap the initial hello frame; return 32-byte AES key or None."""
    try:
        msg = recvMsg(conn)
    except (ConnectionError, OSError):
        return None
    except ValueError:
        writeAudit(None, None, "hello", None, "BAD_REQUEST")
        return None

    if (
        not isinstance(msg, dict)
        or msg.get("action") != "hello"
        or not isinstance(msg.get("key"), str)
        or not msg.get("key")
    ):
        writeAudit(None, None, "hello", None, "BAD_REQUEST")
        return None

    try:
        key = security.unwrapKey(msg["key"])
    except Exception:
        writeAudit(None, None, "hello", None, "BAD_REQUEST")
        return None

    if not isinstance(key, bytes) or len(key) != 32:
        writeAudit(None, None, "hello", None, "BAD_REQUEST")
        return None

    writeAudit(None, None, "hello", None, "OK")
    return key


def serveClient(conn, addr):
    print(f"[server] connected {addr[0]}:{addr[1]}")
    try:
        with conn:
            if SECURE_CHANNEL:
                channelKey = acceptSecureHello(conn)
                if channelKey is None:
                    return
                while True:
                    try:
                        req = recvSecure(conn, channelKey)
                    except (ConnectionError, OSError, ValueError):
                        break
                    sendSecure(conn, handleRequest(req), channelKey)
            else:
                while True:
                    try:
                        req = recvMsg(conn)
                    except (ConnectionError, OSError):
                        break
                    except ValueError:  # bad JSON or bad UTF-8 in a well-framed message
                        req = None
                    sendMsg(conn, handleRequest(req))
    except Exception:
        print(f"[server] error with {addr[0]}:{addr[1]}:\n{traceback.format_exc()}")
    finally:
        print(f"[server] disconnected {addr[0]}:{addr[1]}")


def parseArgs(argv=None):
    parser = argparse.ArgumentParser(description="SBMS socket server")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--secure",
        action="store_true",
        help="Require RSA-OAEP hello handshake and AES-256-GCM encrypted frames",
    )
    mode.add_argument(
        "--plain",
        action="store_true",
        help="Use plain length-prefixed JSON frames (default)",
    )
    return parser.parse_args(argv)


def main(host=HOST, port=PORT):
    database.initDb()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen()
    modeLabel = "secure" if SECURE_CHANNEL else "plain"
    print(f"[server] listening on {host}:{port} ({len(handlers)} actions loaded, mode={modeLabel})")
    try:
        while True:
            conn, addr = listener.accept()
            threading.Thread(target=serveClient, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\n[server] shutting down")
    finally:
        listener.close()


if __name__ == "__main__":
    args = parseArgs()
    if args.secure:
        SECURE_CHANNEL = True
    elif args.plain:
        SECURE_CHANNEL = False
    main()
