"""Generate SBMS bank RSA keys and symmetric keys under sbms/keys/."""

import argparse
import os
from pathlib import Path
import sys

try:
    import security
except ImportError:
    from . import security

KEYS_DIR = Path(__file__).resolve().parent / "keys"
KEY_FILES = ("bank_private.pem", "bank_public.pem", "db.key", "hmac.key")


def setupKeys(keysDir=KEYS_DIR, force=False):
    keysDir = Path(keysDir)
    existing = [name for name in KEY_FILES if (keysDir / name).exists()]
    if existing and not force:
        raise FileExistsError(
            f"Refusing to overwrite existing key file(s) in {keysDir}: "
            f"{', '.join(existing)}. Re-run with --force to regenerate "
            "(warning: existing bank.db encrypted data will become unreadable)."
        )

    keysDir.mkdir(parents=True, exist_ok=True)
    privatePem, publicPem = security.newUserKeys()
    (keysDir / "bank_private.pem").write_text(privatePem, encoding="utf-8")
    (keysDir / "bank_public.pem").write_text(publicPem, encoding="utf-8")
    (keysDir / "db.key").write_bytes(os.urandom(32))
    (keysDir / "hmac.key").write_bytes(os.urandom(32))
    return keysDir


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generate SBMS keys in sbms/keys/.")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing keys (makes an existing bank.db unreadable).",
    )
    args = parser.parse_args(argv)
    try:
        target = setupKeys(KEYS_DIR, force=args.force)
    except FileExistsError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"Generated {', '.join(KEY_FILES)} in {target}")


if __name__ == "__main__":
    main()
