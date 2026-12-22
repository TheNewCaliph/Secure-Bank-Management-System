import json, os, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def sendMsg(sock, obj):
    data = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)

def recvExact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf

def recvMsg(sock):
    size = struct.unpack(">I", recvExact(sock, 4))[0]
    return json.loads(recvExact(sock, size).decode("utf-8"))

def sendSecure(sock, obj, key):
    plain = json.dumps(obj).encode("utf-8")
    nonce = os.urandom(12)
    frame = nonce + AESGCM(key).encrypt(nonce, plain, None)
    sock.sendall(struct.pack(">I", len(frame)) + frame)

def recvSecure(sock, key):
    size = struct.unpack(">I", recvExact(sock, 4))[0]
    frame = recvExact(sock, size)
    if len(frame) < 28:
        raise ValueError("encrypted frame is too short")
    nonce, ct = frame[:12], frame[12:]
    try:
        plain = AESGCM(key).decrypt(nonce, ct, None)
    except Exception as exc:
        raise ValueError("encrypted frame failed to decrypt") from exc
    return json.loads(plain.decode("utf-8"))
