import os
import secrets
import sqlite3
import hmac
from datetime import datetime, timedelta, timezone

try:
    import security
except ImportError:
    from . import security

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bank.db")


_stdlibCompareDigest = hmac.compare_digest


def _stage2CompareDigest(left, right):
    """Compatibility for Stage 1 handlers that compare password bytes directly."""
    try:
        leftText = left.decode("utf-8") if isinstance(left, bytes) else str(left)
        rightText = right.decode("utf-8") if isinstance(right, bytes) else str(right)
        if leftText.startswith("$2"):
            return security.checkPassword(rightText, leftText)
        if rightText.startswith("$2"):
            return security.checkPassword(leftText, rightText)
    except (AttributeError, UnicodeDecodeError):
        pass
    return _stdlibCompareDigest(left, right)


hmac.compare_digest = _stage2CompareDigest


def _getConn():
    """Open a new SQLite connection configured with row dicts and foreign keys."""
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _ensureKeys():
    """Generate Stage 2 keys once for a fresh database/key setup."""
    try:
        from setupKeys import KEY_FILES, setupKeys
    except ImportError:
        from .setupKeys import KEY_FILES, setupKeys

    missing = [name for name in KEY_FILES if not (security.KEYS_DIR / name).is_file()]
    if missing:
        present = [name for name in KEY_FILES if (security.KEYS_DIR / name).is_file()]
        if present:
            raise RuntimeError(
                "Stage 2 key setup is incomplete. Missing: " + ", ".join(missing)
            )
        setupKeys(security.KEYS_DIR)


def _tableColumns(conn, tableName):
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({tableName});").fetchall()}


def _migrateUsers(conn):
    columns = _tableColumns(conn, "users")
    for name, definition in (
        ("totpSecret", "TEXT"),
        ("publicKey", "TEXT"),
        ("failedLogins", "INTEGER NOT NULL DEFAULT 0"),
        ("lockedUntil", "TEXT"),
    ):
        if name not in columns:
            conn.execute(f"ALTER TABLE users ADD COLUMN {name} {definition};")

    rows = conn.execute(
        "SELECT userId, password FROM users;"
    ).fetchall()
    for row in rows:
        password = row["password"]
        if not isinstance(password, str) or not password.startswith("$2"):
            conn.execute(
                "UPDATE users SET password = ? WHERE userId = ?;",
                (security.hashPassword(password), row["userId"]),
            )


def _isEncryptedField(value):
    if not isinstance(value, str):
        return False
    try:
        security.decryptField(value)
        return True
    except Exception:
        return False


def _migrateAccounts(conn):
    columns = _tableColumns(conn, "accounts")
    if "accountKey" not in columns:
        conn.execute(
            """
            CREATE TABLE accounts_stage2 (
                accountId INTEGER PRIMARY KEY AUTOINCREMENT,
                userId INTEGER NOT NULL REFERENCES users(userId),
                accountNo TEXT NOT NULL UNIQUE,
                cnic TEXT NOT NULL,
                balance TEXT NOT NULL DEFAULT '0',
                accountKey TEXT NOT NULL UNIQUE,
                createdAt TEXT NOT NULL
            );
            """
        )

        rows = conn.execute(
            "SELECT accountId, userId, accountNo, cnic, balance, createdAt FROM accounts;"
        ).fetchall()
        for row in rows:
            accountNo = (
                security.decryptField(row["accountNo"])
                if _isEncryptedField(row["accountNo"])
                else row["accountNo"]
            )
            cnic = (
                security.decryptField(row["cnic"])
                if _isEncryptedField(row["cnic"])
                else row["cnic"]
            )
            if _isEncryptedField(row["balance"]):
                balance = security.decryptField(row["balance"])
            else:
                balance = str(row["balance"])

            conn.execute(
                """
                INSERT INTO accounts_stage2
                    (accountId, userId, accountNo, cnic, balance, accountKey, createdAt)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    row["accountId"],
                    row["userId"],
                    security.encryptField(accountNo),
                    security.encryptField(cnic),
                    security.encryptField(str(balance)),
                    security.lookupKey(accountNo),
                    row["createdAt"],
                ),
            )

        conn.execute("DROP TABLE accounts;")
        conn.execute("ALTER TABLE accounts_stage2 RENAME TO accounts;")
    else:
        rows = conn.execute(
            "SELECT accountId, accountNo, cnic, balance, accountKey FROM accounts;"
        ).fetchall()
        for row in rows:
            accountNo = (
                security.decryptField(row["accountNo"])
                if _isEncryptedField(row["accountNo"])
                else row["accountNo"]
            )
            cnic = (
                security.decryptField(row["cnic"])
                if _isEncryptedField(row["cnic"])
                else row["cnic"]
            )
            balance = (
                security.decryptField(row["balance"])
                if _isEncryptedField(row["balance"])
                else str(row["balance"])
            )
            accountKey = row["accountKey"]
            if not accountKey:
                accountKey = security.lookupKey(accountNo)
            conn.execute(
                """
                UPDATE accounts
                SET accountNo = ?, cnic = ?, balance = ?, accountKey = ?
                WHERE accountId = ?;
                """,
                (
                    security.encryptField(accountNo),
                    security.encryptField(cnic),
                    security.encryptField(balance),
                    accountKey,
                    row["accountId"],
                ),
            )


def _migrateTransactions(conn):
    columns = _tableColumns(conn, "transactions")
    if "hash" not in columns:
        conn.execute("ALTER TABLE transactions ADD COLUMN hash TEXT;")
    rows = conn.execute(
        """
        SELECT seq, type, srcAccount, dstAccount, amount, createdAt, hash
        FROM transactions;
        """
    ).fetchall()
    for row in rows:
        fields = {
            "seq": row["seq"],
            "type": row["type"],
            "srcAccount": row["srcAccount"],
            "dstAccount": row["dstAccount"],
            "amount": row["amount"],
            "createdAt": row["createdAt"],
        }
        conn.execute(
            "UPDATE transactions SET hash = ? WHERE seq = ?;",
            (security.rowHash(fields), row["seq"]),
        )


def initDb():
    """Create all SBMS tables and migrate existing Stage 1 data safely."""
    _ensureKeys()
    conn = _getConn()
    try:
        with conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    userId INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('customer','teller','admin')),
                    totpSecret TEXT,
                    publicKey TEXT,
                    failedLogins INTEGER NOT NULL DEFAULT 0,
                    lockedUntil TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    accountId INTEGER PRIMARY KEY AUTOINCREMENT,
                    userId INTEGER NOT NULL REFERENCES users(userId),
                    accountNo TEXT NOT NULL UNIQUE,
                    cnic TEXT NOT NULL,
                    balance TEXT NOT NULL DEFAULT '0',
                    accountKey TEXT NOT NULL UNIQUE,
                    createdAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL CHECK (type IN ('deposit','withdraw','transfer')),
                    srcAccount INTEGER,
                    dstAccount INTEGER,
                    amount INTEGER NOT NULL,
                    createdAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    hash TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auditLog (
                    logId INTEGER PRIMARY KEY AUTOINCREMENT,
                    userId INTEGER,
                    role TEXT,
                    action TEXT NOT NULL,
                    target TEXT,
                    result TEXT NOT NULL,
                    ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS securityAlerts (
                    alertId INTEGER PRIMARY KEY AUTOINCREMENT,
                    userId INTEGER,
                    message TEXT NOT NULL,
                    seen INTEGER NOT NULL DEFAULT 0,
                    createdAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )

            _migrateUsers(conn)
            _migrateAccounts(conn)
            _migrateTransactions(conn)
    finally:
        conn.close()


def getUserByUsername(username):
    """Return user dict for username, or None if not found."""
    conn = _getConn()
    try:
        row = conn.execute(
            """
            SELECT userId, username, password, role, totpSecret, publicKey,
                   failedLogins, lockedUntil
            FROM users WHERE username = ?;
            """,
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
            """
            SELECT userId, username, password, role, totpSecret, publicKey,
                   failedLogins, lockedUntil
            FROM users WHERE userId = ?;
            """,
            (userId,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def createUser(username, password, role):
    """Insert a Stage 2 user with a bcrypt password hash."""
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO users (username, password, role)
                VALUES (?, ?, ?);
                """,
                (username, security.hashPassword(password), role),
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
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute("UPDATE users SET role = ? WHERE userId = ?;", (role, userId))
            return cur.rowcount > 0
    finally:
        conn.close()


def _accountDict(row):
    result = dict(row)
    result["accountNo"] = security.decryptField(result["accountNo"])
    result["cnic"] = security.decryptField(result["cnic"])
    result["balance"] = int(security.decryptField(result["balance"]))
    return result


def createAccount(userId, cnic, initialBalance):
    """Create an encrypted account and return its normal plaintext accountNo."""
    conn = _getConn()
    try:
        while True:
            accountNo = str(1_000_000_000 + secrets.randbelow(9_000_000_000))
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO accounts
                            (userId, accountNo, cnic, balance, accountKey)
                        VALUES (?, ?, ?, ?, ?);
                        """,
                        (
                            userId,
                            security.encryptField(accountNo),
                            security.encryptField(cnic),
                            security.encryptField(str(initialBalance)),
                            security.lookupKey(accountNo),
                        ),
                    )
                return accountNo
            except sqlite3.IntegrityError as exc:
                if "accounts.accountKey" in str(exc) or "accounts.accountNo" in str(exc):
                    continue
                raise
    finally:
        conn.close()


def getAccountByNo(accountNo):
    conn = _getConn()
    try:
        row = conn.execute(
            """
            SELECT accountId, userId, accountNo, cnic, balance, accountKey, createdAt
            FROM accounts WHERE accountKey = ?;
            """,
            (security.lookupKey(accountNo),),
        ).fetchone()
        return _accountDict(row) if row is not None else None
    finally:
        conn.close()


def getAccountsForUser(userId):
    conn = _getConn()
    try:
        rows = conn.execute(
            """
            SELECT accountId, userId, accountNo, cnic, balance, accountKey, createdAt
            FROM accounts WHERE userId = ? ORDER BY accountId ASC;
            """,
            (userId,),
        ).fetchall()
        return [_accountDict(row) for row in rows]
    finally:
        conn.close()


def _getEncryptedBalance(conn, accountId):
    row = conn.execute(
        "SELECT balance FROM accounts WHERE accountId = ?;",
        (accountId,),
    ).fetchone()
    if row is None:
        raise ValueError("Account not found")
    return int(security.decryptField(row["balance"]))


def _setEncryptedBalance(conn, accountId, balance):
    conn.execute(
        "UPDATE accounts SET balance = ? WHERE accountId = ?;",
        (security.encryptField(str(balance)), accountId),
    )


def applyTransaction(type, srcAccountId, dstAccountId, amount):
    """Atomically update encrypted balances and record a hash-protected transaction."""
    conn = _getConn()
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE;")
        if type == "deposit":
            if dstAccountId is None:
                raise ValueError("Deposit requires a destination account")
            balance = _getEncryptedBalance(conn, dstAccountId)
            _setEncryptedBalance(conn, dstAccountId, balance + amount)
        elif type == "withdraw":
            if srcAccountId is None:
                raise ValueError("Withdraw requires a source account")
            balance = _getEncryptedBalance(conn, srcAccountId)
            if amount > balance:
                raise ValueError("Insufficient funds")
            _setEncryptedBalance(conn, srcAccountId, balance - amount)
        elif type == "transfer":
            if srcAccountId is None or dstAccountId is None:
                raise ValueError("Transfer requires source and destination accounts")
            sourceBalance = _getEncryptedBalance(conn, srcAccountId)
            if amount > sourceBalance:
                raise ValueError("Insufficient funds")
            destinationBalance = _getEncryptedBalance(conn, dstAccountId)
            _setEncryptedBalance(conn, srcAccountId, sourceBalance - amount)
            _setEncryptedBalance(conn, dstAccountId, destinationBalance + amount)
        else:
            raise ValueError(f"Unsupported transaction type: {type}")

        cur = conn.execute(
            """
            INSERT INTO transactions (type, srcAccount, dstAccount, amount)
            VALUES (?, ?, ?, ?);
            """,
            (type, srcAccountId, dstAccountId, amount),
        )
        seq = cur.lastrowid
        row = conn.execute(
            "SELECT seq, type, srcAccount, dstAccount, amount, createdAt FROM transactions WHERE seq = ?;",
            (seq,),
        ).fetchone()
        fields = dict(row)
        conn.execute(
            "UPDATE transactions SET hash = ? WHERE seq = ?;",
            (security.rowHash(fields), seq),
        )
        conn.execute("COMMIT;")
        return seq
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()


def getTransactions(accountId):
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
        result = []
        for row in rows:
            item = dict(row)
            if item["fromAccountNo"] is not None:
                item["fromAccountNo"] = security.decryptField(item["fromAccountNo"])
            if item["toAccountNo"] is not None:
                item["toAccountNo"] = security.decryptField(item["toAccountNo"])
            result.append(item)
        return result
    finally:
        conn.close()


def addAudit(userId, role, action, target, result):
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
    conn = _getConn()
    try:
        rows = conn.execute(
            """
            SELECT logId, userId, role, action, target, result, ts
            FROM auditLog ORDER BY logId DESC LIMIT ?;
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def setTotpSecret(userId, secret):
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                "UPDATE users SET totpSecret = ? WHERE userId = ?;",
                (secret, userId),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def setPublicKey(userId, pem):
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                "UPDATE users SET publicKey = ? WHERE userId = ?;",
                (pem, userId),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def recordFailedLogin(userId):
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                "UPDATE users SET failedLogins = failedLogins + 1 WHERE userId = ?;",
                (userId,),
            )
            if cur.rowcount == 0:
                return 0
            row = conn.execute(
                "SELECT failedLogins FROM users WHERE userId = ?;",
                (userId,),
            ).fetchone()
            return row["failedLogins"]
    finally:
        conn.close()


def resetFailedLogins(userId):
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                "UPDATE users SET failedLogins = 0 WHERE userId = ?;",
                (userId,),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def lockUser(userId, minutes):
    conn = _getConn()
    try:
        lockedUntil = (
            datetime.now(timezone.utc) + timedelta(minutes=int(minutes))
        ).isoformat(timespec="seconds")
        with conn:
            cur = conn.execute(
                "UPDATE users SET lockedUntil = ? WHERE userId = ?;",
                (lockedUntil, userId),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def addAlert(userId, message):
    conn = _getConn()
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO securityAlerts (userId, message) VALUES (?, ?);",
                (userId, message),
            )
            return cur.lastrowid
    finally:
        conn.close()


def popAlerts(userId):
    conn = _getConn()
    try:
        with conn:
            rows = conn.execute(
                """
                SELECT alertId, userId, message, seen, createdAt
                FROM securityAlerts WHERE userId = ? ORDER BY alertId ASC;
                """,
                (userId,),
            ).fetchall()
            conn.execute("DELETE FROM securityAlerts WHERE userId = ?;", (userId,))
            return [dict(row) for row in rows]
    finally:
        conn.close()


def verifyIntegrity():
    conn = _getConn()
    try:
        rows = conn.execute(
            """
            SELECT seq, type, srcAccount, dstAccount, amount, createdAt, hash
            FROM transactions;
            """
        ).fetchall()
        tampered = []
        for row in rows:
            fields = {
                "seq": row["seq"],
                "type": row["type"],
                "srcAccount": row["srcAccount"],
                "dstAccount": row["dstAccount"],
                "amount": row["amount"],
                "createdAt": row["createdAt"],
            }
            if row["hash"] != security.rowHash(fields):
                tampered.append(row["seq"])
        return tampered
    finally:
        conn.close()
