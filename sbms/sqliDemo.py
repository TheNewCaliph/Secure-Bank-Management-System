"""SQL injection demo (Stage 2). Owner: Shifa.

Two login functions that run the same query against a temporary SQLite database:

  loginV1Vulnerable  builds the SQL by joining strings, so input such as
                     ' OR '1'='1 changes the meaning of the query.
  loginV2Secure      sends the same query with ? parameters, so the input is
                     only ever data and never becomes SQL.

This file is a standalone demo: it is not an action in the server contract and
nothing else imports it. It creates its own temporary SQLite database at startup
and removes it at the end, never reading or writing bank.db. Plain passwords are
stored in that temporary database only to illustrate SQL injection on a
WHERE username = ... AND password = ... query; the real SBMS login stores and
verifies bcrypt password hashes.

Usage, from inside sbms/:
    python sqliDemo.py                 run the full demo (exit code 0 = v1 fell, v2 held)
    python sqliDemo.py USER PASSWORD   try one username/password pair on both versions
"""

import atexit
import os
import sqlite3
import sys
import tempfile

COLUMNS = "userId, username, role"

DEMO_USERS = [
    ("admin", "admin123", "admin"),
    ("teller1", "teller123", "teller"),
    ("ali", "ali123", "customer"),
    ("sara", "sara123", "customer"),
]

_demoDbPath = None


def _createDemoDb():
    fd, path = tempfile.mkstemp(prefix="sbms_sqli_demo_", suffix=".db")
    os.close(fd)
    conn = sqlite3.connect(path, timeout=10.0)
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE users (
                    userId   INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL,
                    role     TEXT NOT NULL
                );
                """
            )
            conn.executemany(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?);",
                DEMO_USERS,
            )
    finally:
        conn.close()
    return path


def _removeDemoDb(path):
    if path and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


def _connect():
    global _demoDbPath
    if _demoDbPath is None or not os.path.exists(_demoDbPath):
        _demoDbPath = _createDemoDb()
        atexit.register(_removeDemoDb, _demoDbPath)
    conn = sqlite3.connect(_demoDbPath, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


# ---------- v1: vulnerable ----------

def buildV1Query(username, password):
    """The vulnerable query: user input is pasted straight into the SQL text."""
    return (
        f"SELECT {COLUMNS} FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )


def loginV1Vulnerable(username, password):
    """Return {userId, username, role} for the first matching row, or None."""
    conn = _connect()
    try:
        row = conn.execute(buildV1Query(username, password)).fetchone()
        return dict(row) if row is not None else None
    except sqlite3.Error:
        # An injected quote can break the SQL; to the caller that is a failed login.
        return None
    finally:
        conn.close()


# ---------- v2: secure ----------

V2_QUERY = f"SELECT {COLUMNS} FROM users WHERE username = ? AND password = ?"


def loginV2Secure(username, password):
    """Same query as v1, but with ? parameters. Return the user dict or None."""
    conn = _connect()
    try:
        row = conn.execute(V2_QUERY, (username, password)).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


# ---------- demo runner ----------

# (label, username, password, should v1 log in, should v2 log in)
SCENARIOS = [
    ("Normal login, right password", "admin", "admin123", True, True),
    ("Normal login, wrong password", "admin", "wrongpass", False, False),
    ("Injection in password field", "admin", "' OR '1'='1", True, False),
    ("Injection, username does not exist", "nobody", "' OR '1'='1", True, False),
    ("Injection in username, comments out the password check", "admin'--", "x", True, False),
]


def describe(user):
    if user is None:
        return "REJECTED"
    return f"LOGGED IN as {user['username']} ({user['role']})"


def tryBoth(username, password):
    """Run one pair on both versions, print the evidence, return (v1User, v2User)."""
    print(f"  username: {username!r}   password: {password!r}")
    print(f"  v1 SQL:   {buildV1Query(username, password)}")
    v1 = loginV1Vulnerable(username, password)
    print(f"  v1 (vulnerable): {describe(v1)}")
    print(f"  v2 SQL:   {V2_QUERY}   params = ({username!r}, {password!r})")
    v2 = loginV2Secure(username, password)
    print(f"  v2 (secure):     {describe(v2)}")
    return v1, v2


def runDemo():
    """Run every scenario; return True when v1 and v2 behave as expected in all."""
    allGood = True
    for number, (label, username, password, v1Expected, v2Expected) in enumerate(SCENARIOS, 1):
        print(f"[{number}] {label}")
        v1, v2 = tryBoth(username, password)
        passed = (v1 is not None) == v1Expected and (v2 is not None) == v2Expected
        print(f"  -> {'as expected' if passed else 'UNEXPECTED RESULT'}\n")
        allGood = allGood and passed

    if allGood:
        print("Result: SQL injection logs in on v1 and fails on v2.")
    else:
        print("Result: demo did not behave as expected.")
    return allGood


def main(argv):
    global _demoDbPath
    if len(argv) not in (1, 3):
        print("usage: python sqliDemo.py [USERNAME PASSWORD]")
        return 2
    _demoDbPath = _createDemoDb()
    try:
        if len(argv) == 3:
            tryBoth(argv[1], argv[2])
            return 0
        return 0 if runDemo() else 1
    finally:
        path, _demoDbPath = _demoDbPath, None
        _removeDemoDb(path)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
