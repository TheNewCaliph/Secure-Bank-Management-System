"""Cryptographic helpers for SBMS (passwords, TOTP, AES-256-GCM, HMAC, RSA)."""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

import bcrypt
import pyotp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYS_DIR = Path(__file__).resolve().parent / "keys"
_keyCache = {}


def _loadKey(name, loader=None):
    path = (Path(KEYS_DIR) / name).resolve()
    st = path.stat()
    tag = (st.st_mtime_ns, st.st_size)
    cacheKey = (path, loader)
    cached = _keyCache.get(cacheKey)
    if cached is not None and cached[0] == tag:
        return cached[1]
    raw = path.read_bytes()
    value = loader(raw) if loader is not None else raw
    _keyCache[cacheKey] = (tag, value)
    return value


def _parsePrivatePem(pemBytes):
    return serialization.load_pem_private_key(pemBytes, password=None)


def _parsePublicPem(pemBytes):
    return serialization.load_pem_public_key(pemBytes)


def _dbKey():
    key = _loadKey("db.key")
    if len(key) != 32:
        raise ValueError("db.key must be 32 bytes")
    return key


def _hmacKey():
    key = _loadKey("hmac.key")
    if len(key) != 32:
        raise ValueError("hmac.key must be 32 bytes")
    return key


def _bankPrivateKey():
    return _loadKey("bank_private.pem", _parsePrivatePem)


def _bankPublicKey():
    return _loadKey("bank_public.pem", _parsePublicPem)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def hashPassword(pw):
    pwBytes = pw.encode("utf-8") if isinstance(pw, str) else pw
    return bcrypt.hashpw(pwBytes, bcrypt.gensalt()).decode("utf-8")


def checkPassword(pw, hashed):
    try:
        pwBytes = pw.encode("utf-8") if isinstance(pw, str) else pw
        hashedBytes = hashed.encode("utf-8") if isinstance(hashed, str) else hashed
        return bool(bcrypt.checkpw(pwBytes, hashedBytes))
    except (ValueError, TypeError, AttributeError):
        return False


def newTotpSecret():
    return pyotp.random_base32()


def checkTotp(secret, code):
    if not isinstance(secret, str) or not secret or code is None:
        return False
    codeStr = code.strip() if isinstance(code, str) else str(code).strip()
    if len(codeStr) != 6 or not codeStr.isdigit():
        return False
    try:
        totp = pyotp.TOTP(secret, digits=6, interval=30)
        return bool(totp.verify(codeStr, valid_window=1))
    except Exception:
        return False


def encryptField(text):
    plain = text.encode("utf-8") if isinstance(text, str) else text
    nonce = os.urandom(12)
    ct = AESGCM(_dbKey()).encrypt(nonce, plain, None)
    return base64.b64encode(nonce + ct).decode("ascii")


def decryptField(blob):
    b64 = blob.strip().encode("ascii") if isinstance(blob, str) else blob
    raw = base64.b64decode(b64, validate=True)
    if len(raw) < 28:
        raise ValueError("encrypted field blob is too short")
    nonce, ct = raw[:12], raw[12:]
    plain = AESGCM(_dbKey()).decrypt(nonce, ct, None)
    return plain.decode("utf-8")


def lookupKey(accountNo):
    msg = accountNo if isinstance(accountNo, bytes) else str(accountNo).encode("utf-8")
    return hmac.new(_hmacKey(), msg, hashlib.sha256).hexdigest()


def rowHash(fields):
    return hashlib.sha256(canonical(fields)).hexdigest()


def newUserKeys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    privatePem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    publicPem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return privatePem, publicPem


def _pssSignPadding():
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def _pssVerifyPadding():
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.AUTO,
    )


def _signKey(privKey, data):
    sig = privKey.sign(data, _pssSignPadding(), hashes.SHA256())
    return base64.b64encode(sig).decode("ascii")


def _verifyKey(pubKey, data, sig):
    try:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            return False
        rawSig = base64.b64decode(
            sig.strip().encode("ascii") if isinstance(sig, str) else sig,
            validate=True,
        )
        pubKey.verify(rawSig, bytes(data), _pssVerifyPadding(), hashes.SHA256())
        return True
    except Exception:
        return False


def signWith(privatePem, data):
    pemBytes = privatePem.encode("utf-8") if isinstance(privatePem, str) else privatePem
    privKey = _parsePrivatePem(pemBytes)
    return _signKey(privKey, data)


def verifyWith(publicPem, data, sig):
    try:
        pemBytes = publicPem.encode("utf-8") if isinstance(publicPem, str) else publicPem
        pubKey = _parsePublicPem(pemBytes)
        return _verifyKey(pubKey, data, sig)
    except Exception:
        return False


def bankSign(data):
    return _signKey(_bankPrivateKey(), data)


def bankVerify(data, sig):
    try:
        return _verifyKey(_bankPublicKey(), data, sig)
    except Exception:
        return False


def _oaepPadding():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def wrapKey(aesKey):
    ct = _bankPublicKey().encrypt(aesKey, _oaepPadding())
    return base64.b64encode(ct).decode("ascii")


def unwrapKey(blob):
    ct = base64.b64decode(
        blob.strip().encode("ascii") if isinstance(blob, str) else blob,
        validate=True,
    )
    return _bankPrivateKey().decrypt(ct, _oaepPadding())
