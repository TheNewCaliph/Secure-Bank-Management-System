"""Self-check script for SBMS security helpers and key setup."""

import os
from pathlib import Path
import sys
import tempfile

import pyotp

try:
    import security
    from setupKeys import KEY_FILES, setupKeys
except ImportError:
    from . import security
    from .setupKeys import KEY_FILES, setupKeys

passed = 0
failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {name}")
    else:
        failed += 1
        print(f"FAIL  {name}")


def main():
    origKeysDir = security.KEYS_DIR
    with tempfile.TemporaryDirectory() as tmp:
        tmpKeys = Path(tmp) / "keys"
        security.KEYS_DIR = tmpKeys
        try:
            setupKeys(tmpKeys)
            refused = False
            try:
                setupKeys(tmpKeys, force=False)
            except FileExistsError:
                refused = True
            filesOk = (
                all((tmpKeys / name).is_file() for name in KEY_FILES)
                and len((tmpKeys / "db.key").read_bytes()) == 32
                and len((tmpKeys / "hmac.key").read_bytes()) == 32
                and refused
            )
            check("setupKeys creates keys and refuses overwrite without --force", filesOk)

            hashed = security.hashPassword("s3cureP@ss!")
            check(
                "password hash/check",
                isinstance(hashed, str)
                and security.checkPassword("s3cureP@ss!", hashed)
                and not security.checkPassword("wrongPass", hashed),
            )

            secret = security.newTotpSecret()
            rightCode = pyotp.TOTP(secret, digits=6, interval=30).now()
            wrongCode = f"{(int(rightCode) + 1) % 1000000:06d}"
            check("TOTP right code passes", security.checkTotp(secret, rightCode))
            check("TOTP wrong code fails", not security.checkTotp(secret, wrongCode))

            plain = "42101-1234567-1"
            enc1 = security.encryptField(plain)
            enc2 = security.encryptField(plain)
            check("encrypt/decrypt round trip", security.decryptField(enc1) == plain)
            check("two encryptions of same text differ", enc1 != enc2)

            k1 = security.lookupKey("1000000001")
            k2 = security.lookupKey("1000000001")
            k3 = security.lookupKey("1000000002")
            h1 = security.rowHash({"b": 2, "a": 1})
            h2 = security.rowHash({"a": 1, "b": 2})
            check("lookupKey is stable (and rowHash canonical)", k1 == k2 and k1 != k3 and h1 == h2)

            privPem, pubPem = security.newUserKeys()
            payload = security.canonical({"from": "1000000001", "to": "1000000002", "amount": 500})
            sig = security.signWith(privPem, payload)
            tampered = bytes([payload[0] ^ 1]) + payload[1:]
            check("sign/verify passes on valid signature", security.verifyWith(pubPem, payload, sig))
            check(
                "sign/verify fails after changing one byte",
                not security.verifyWith(pubPem, tampered, sig)
                and not security.verifyWith(pubPem, payload, "not-valid-base64!!!"),
            )

            bsig = security.bankSign(payload)
            check(
                "bankSign/bankVerify",
                security.bankVerify(payload, bsig) and not security.bankVerify(tampered, bsig),
            )

            aesKey = os.urandom(32)
            wrapped = security.wrapKey(aesKey)
            check("wrapKey/unwrapKey round trip", security.unwrapKey(wrapped) == aesKey)
        finally:
            security.KEYS_DIR = origKeysDir

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
