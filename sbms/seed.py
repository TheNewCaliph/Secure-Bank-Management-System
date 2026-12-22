try:
    import database
    import security
except ImportError:
    from . import database
    from . import security

DEMO_USERS = [
    ("admin", "admin123", "admin", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXA", None),
    ("teller1", "teller123", "teller", "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLB", None),
    ("ali", "ali123", "customer", "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LC", ("42101-0000001-1", 50000)),
    ("sara", "sara123", "customer", "NB2W45DFOIZA23LPNB2W45DFOIZA23LD", ("42101-0000002-2", 50000)),
]


def _ensureKeys():
    try:
        from setupKeys import setupKeys
    except ImportError:
        from .setupKeys import setupKeys

    required = ("bank_private.pem", "bank_public.pem", "db.key", "hmac.key")
    if not all((security.KEYS_DIR / name).is_file() for name in required):
        setupKeys(security.KEYS_DIR)


def seed():
    """Initialize bank.db and safely populate the Stage 2 demo data."""
    _ensureKeys()
    database.initDb()

    for username, password, role, totpSecret, accountInfo in DEMO_USERS:
        existing = database.getUserByUsername(username)
        if existing is None:
            userId = database.createUser(username, password, role)
            print(f"Created user '{username}' ({role}) -> userId={userId}")
            currentSecret = None
        else:
            userId = existing["userId"]
            print(f"User '{username}' already exists -> userId={userId}")
            currentSecret = existing.get("totpSecret")

        if not currentSecret:
            database.setTotpSecret(userId, totpSecret)
            currentSecret = totpSecret
        print(f"  TOTP secret for '{username}': {currentSecret}")

        if accountInfo is not None:
            cnic, openingBalance = accountInfo
            accounts = database.getAccountsForUser(userId)
            if not accounts:
                accountNo = database.createAccount(userId, cnic, openingBalance)
                print(
                    f"  Created account for '{username}': "
                    f"accountNo={accountNo}, balance={openingBalance}"
                )
            else:
                for acc in accounts:
                    print(
                        f"  Existing account for '{username}': "
                        f"accountNo={acc['accountNo']}, balance={acc['balance']}"
                    )


if __name__ == "__main__":
    seed()
