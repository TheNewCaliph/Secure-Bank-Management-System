import os
import secrets
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bank.db")


def _getConn():
    """Open a new SQLite connection configured with row dicts and foreign keys."""
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def initDb():
    """Create all SBMS tables if they do not already exist."""
    conn = _getConn()
    try:
        with conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    userId   INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL,
                    role     TEXT NOT NULL CHECK (role IN ('customer','teller','admin'))
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    accountId INTEGER PRIMARY KEY AUTOINCREMENT,
                    userId    INTEGER NOT NULL REFERENCES users(userId),
                    accountNo TEXT NOT NULL UNIQUE,
                    cnic      TEXT NOT NULL,
                    balance   INTEGER NOT NULL DEFAULT 0,
                    createdAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
                    type       TEXT NOT NULL CHECK (type IN ('deposit','withdraw','transfer')),
                    srcAccount INTEGER,
                    dstAccount INTEGER,
                    amount     INTEGER NOT NULL,
                    createdAt  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auditLog (
                    logId  INTEGER PRIMARY KEY AUTOINCREMENT,
                    userId INTEGER,
                    role   TEXT,
                    action TEXT NOT NULL,
                    target TEXT,
                    result TEXT NOT NULL,
                    ts     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
    finally:
        conn.close()


def getUserByUsername(username):
    """Return user dict for username, or None if not found."""
    conn = _getConn()
    try:
        row = conn.execute(
            "SELECT userId, username, password, role FROM users WHERE username = ?;",
            (username,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def getUserById(userId):
    """Return user dict for userId, or None if not found."""
    conn = _getConn()
    try:
        row = conn.execute(
            "SELECT userId, username, password, role FROM users WHERE userId = ?;",
            (userId,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def createUser(username, password, role):
    """Insert a new user and return userId; raise ValueError if username exists."""
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?);",
                (username, password, role),
            )
            return cur.lastrowid
    except sqlite3.IntegrityError as exc:
        if "UNIQUE" in str(exc).upper():
            raise ValueError(f"Username already exists: {username}") from exc
        raise
    finally:
        conn.close()


def listUsers():
    """Return all users as dicts without passwords."""
    conn = _getConn()
    try:
        rows = conn.execute(
            "SELECT userId, username, role FROM users ORDER BY userId ASC;"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def setRole(userId, role):
    """Update a user's role; return True if updated, False if userId does not exist."""
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                "UPDATE users SET role = ? WHERE userId = ?;",
                (role, userId),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def createAccount(userId, cnic, initialBalance):
    """Create an account with a random unique 10-digit accountNo and return it."""
    conn = _getConn()
    try:
        while True:
            accountNo = str(1_000_000_000 + secrets.randbelow(9_000_000_000))
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO accounts (userId, accountNo, cnic, balance)
                        VALUES (?, ?, ?, ?);
                        """,
                        (userId, accountNo, cnic, initialBalance),
                    )
                return accountNo
            except sqlite3.IntegrityError as exc:
                # Retry only on accountNo collision; propagate FK or other constraint errors.
                if "accounts.accountNo" in str(exc):
                    continue
                raise
    finally:
        conn.close()


def getAccountByNo(accountNo):
    """Return account dict for accountNo, or None if not found."""
    conn = _getConn()
    try:
        row = conn.execute(
            """
            SELECT accountId, userId, accountNo, cnic, balance, createdAt
            FROM accounts
            WHERE accountNo = ?;
            """,
            (accountNo,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def getAccountsForUser(userId):
    """Return list of account dicts owned by userId."""
    conn = _getConn()
    try:
        rows = conn.execute(
            """
            SELECT accountId, userId, accountNo, cnic, balance, createdAt
            FROM accounts
            WHERE userId = ?
            ORDER BY accountId ASC;
            """,
            (userId,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def applyTransaction(type, srcAccountId, dstAccountId, amount):
    """Atomically update account balance(s) and record the transaction, returning seq."""
    conn = _getConn()
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE;")
        if type == "deposit":
            conn.execute(
                "UPDATE accounts SET balance = balance + ? WHERE accountId = ?;",
                (amount, dstAccountId),
            )
        elif type == "withdraw":
            conn.execute(
                "UPDATE accounts SET balance = balance - ? WHERE accountId = ?;",
                (amount, srcAccountId),
            )
        elif type == "transfer":
            conn.execute(
                "UPDATE accounts SET balance = balance - ? WHERE accountId = ?;",
                (amount, srcAccountId),
            )
            conn.execute(
                "UPDATE accounts SET balance = balance + ? WHERE accountId = ?;",
                (amount, dstAccountId),
            )
        else:
            raise ValueError(f"Unsupported transaction type: {type}")

        cur = conn.execute(
            """
            INSERT INTO transactions (type, srcAccount, dstAccount, amount)
            VALUES (?, ?, ?, ?);
            """,
            (type, srcAccountId, dstAccountId, amount),
        )
        conn.execute("COMMIT;")
        return cur.lastrowid
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()


def getTransactions(accountId):
    """Return transactions involving accountId, newest first, with account numbers."""
    conn = _getConn()
    try:
        rows = conn.execute(
            """
            SELECT t.seq, t.type, t.srcAccount, t.dstAccount,
                   src.accountNo AS fromAccountNo,
                   dst.accountNo AS toAccountNo,
                   t.amount, t.createdAt
            FROM transactions t
            LEFT JOIN accounts src ON src.accountId = t.srcAccount
            LEFT JOIN accounts dst ON dst.accountId = t.dstAccount
            WHERE t.srcAccount = ? OR t.dstAccount = ?
            ORDER BY t.seq DESC;
            """,
            (accountId, accountId),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def addAudit(userId, role, action, target, result):
    """Insert an audit log entry and return its logId."""
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO auditLog (userId, role, action, target, result)
                VALUES (?, ?, ?, ?, ?);
                """,
                (userId, role, action, target, result),
            )
            return cur.lastrowid
    finally:
        conn.close()


def getAuditLog(limit):
    """Return up to limit audit log rows, newest first."""
    conn = _getConn()
    try:
        rows = conn.execute(
            """
            SELECT logId, userId, role, action, target, result, ts
            FROM auditLog
            ORDER BY logId DESC
            LIMIT ?;
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
