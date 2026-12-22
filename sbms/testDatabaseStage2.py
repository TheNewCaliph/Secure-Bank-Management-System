import os
import sqlite3
import tempfile
import sys

try:
    import database
    import security
except ImportError:
    from . import database
    from . import security


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    print("PASS  " + name)


def main():
    originalDbPath = database.DB_PATH
    with tempfile.TemporaryDirectory() as tmp:
        database.DB_PATH = os.path.join(tmp, "stage2-test.db")
        try:
            database.initDb()
            userId = database.createUser("stage2-user", "Secret123!", "customer")

            user = database.getUserById(userId)
            check("password is bcrypt and plaintext does not verify",
                  user["password"].startswith("$2")
                  and security.checkPassword("Secret123!", user["password"])
                  and not security.checkPassword("wrong", user["password"]))

            check("TOTP and public key setters work",
                  database.setTotpSecret(userId, "JBSWY3DPEHPK3PXP")
                  and database.setPublicKey(userId, "test-public-key"))

            accountNo = database.createAccount(userId, "42101-1234567-1", 100)
            account = database.getAccountByNo(accountNo)
            check("account lookup returns decrypted account values",
                  account["accountNo"] == accountNo
                  and account["cnic"] == "42101-1234567-1"
                  and account["balance"] == 100)

            conn = sqlite3.connect(database.DB_PATH)
            raw = conn.execute(
                "SELECT accountNo, cnic, balance, accountKey FROM accounts;"
            ).fetchone()
            conn.close()
            check("raw account fields are encrypted and keyed",
                  raw[0] != accountNo
                  and raw[1] != "42101-1234567-1"
                  and raw[2] != "100"
                  and raw[3] == security.lookupKey(accountNo))

            seq = database.applyTransaction("deposit", None, account["accountId"], 25)
            check("transaction integrity starts valid",
                  database.verifyIntegrity() == [])
            check("failed login counter increments",
                  database.recordFailedLogin(userId) == 1
                  and database.recordFailedLogin(userId) == 2)
            check("failed login counter resets",
                  database.resetFailedLogins(userId)
                  and database.getUserById(userId)["failedLogins"] == 0)
            check("failed login lockout is stored",
                  database.lockUser(userId, 15)
                  and database.getUserById(userId)["lockedUntil"] is not None)

            alertId = database.addAlert(userId, "Suspicious login")
            alerts = database.popAlerts(userId)
            check("security alerts are returned and popped",
                  alertId > 0
                  and len(alerts) == 1
                  and alerts[0]["message"] == "Suspicious login"
                  and database.popAlerts(userId) == [])

            conn = sqlite3.connect(database.DB_PATH)
            conn.execute(
                "UPDATE transactions SET amount = amount + 1 WHERE seq = ?;",
                (seq,),
            )
            conn.commit()
            conn.close()
            check("transaction tampering is detected",
                  seq in database.verifyIntegrity())

            migrationDir = tempfile.TemporaryDirectory()
            try:
                database.DB_PATH = os.path.join(migrationDir.name, "stage1.db")
                conn = sqlite3.connect(database.DB_PATH)
                conn.executescript(
                    """
                    CREATE TABLE users (
                        userId INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL UNIQUE,
                        password TEXT NOT NULL,
                        role TEXT NOT NULL
                    );
                    CREATE TABLE accounts (
                        accountId INTEGER PRIMARY KEY AUTOINCREMENT,
                        userId INTEGER NOT NULL,
                        accountNo TEXT NOT NULL UNIQUE,
                        cnic TEXT NOT NULL,
                        balance INTEGER NOT NULL DEFAULT 0,
                        createdAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE transactions (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        type TEXT NOT NULL,
                        srcAccount INTEGER,
                        dstAccount INTEGER,
                        amount INTEGER NOT NULL,
                        createdAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                    INSERT INTO users (username, password, role)
                    VALUES ('legacy', 'legacypass', 'customer');
                    INSERT INTO accounts (userId, accountNo, cnic, balance)
                    VALUES (1, '1000000001', '42101-1234567-1', 500);
                    """
                )
                conn.commit()
                conn.close()

                database.initDb()
                legacy = database.getUserByUsername("legacy")
                legacyAccount = database.getAccountByNo("1000000001")
                check("Stage 1 database migrates users and accounts",
                      security.checkPassword("legacypass", legacy["password"])
                      and legacyAccount["accountNo"] == "1000000001"
                      and legacyAccount["cnic"] == "42101-1234567-1"
                      and legacyAccount["balance"] == 500)
            finally:
                migrationDir.cleanup()
        finally:
            database.DB_PATH = originalDbPath


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("FAIL  " + str(exc), file=sys.stderr)
        sys.exit(1)
