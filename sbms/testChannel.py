"""Self-check for the SBMS encrypted wire channel (RSA-OAEP hello + AES-256-GCM)."""

import os
import socket
import sys
import threading

import pyotp

try:
    import database
    from protocol import recvSecure, sendMsg, sendSecure
    import security
    import seed
    import server
    from setupKeys import KEY_FILES, setupKeys
except ImportError:
    from . import database, security, seed, server
    from .protocol import recvSecure, sendMsg, sendSecure
    from .setupKeys import KEY_FILES, setupKeys

passed = 0
failed = 0


def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {name}")
    else:
        failed += 1
        print(f"FAIL  {name}" + (f" -> {detail}" if detail else ""))


class RecordingSocket:
    """Forwards socket methods while recording every byte sent on the wire."""

    def __init__(self, sock):
        self._sock = sock
        self.sent = bytearray()

    def sendall(self, data):
        self.sent.extend(data)
        return self._sock.sendall(data)

    def recv(self, n):
        return self._sock.recv(n)

    def settimeout(self, value):
        return self._sock.settimeout(value)

    def close(self):
        return self._sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def ensureReady():
    if not all((security.KEYS_DIR / name).is_file() for name in KEY_FILES):
        setupKeys(security.KEYS_DIR)
    database.initDb()
    if database.getUserByUsername("admin") is None:
        seed.seed()


def adminLoginData():
    admin = database.getUserByUsername("admin") or {}
    data = {"username": "admin", "password": "admin123"}
    totpSecret = admin.get("totpSecret")
    if totpSecret:
        data["otp"] = pyotp.TOTP(totpSecret, digits=6, interval=30).now()
    return data


def closedWithoutReply(sock):
    sock.settimeout(3.0)
    try:
        chunk = sock.recv(1024)
        return chunk == b""
    except socket.timeout:
        return False
    except (ConnectionError, OSError):
        return True


def main():
    ensureReady()

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]

    threads = []

    def acceptLoop():
        while True:
            try:
                conn, addr = listener.accept()
            except OSError:
                break
            t = threading.Thread(target=server.serveClient, args=(conn, addr), daemon=True)
            t.start()
            threads.append(t)

    origMode = server.SECURE_CHANNEL
    server.SECURE_CHANNEL = True
    acceptThread = threading.Thread(target=acceptLoop, daemon=True)
    acceptThread.start()

    try:
        # 1 & 2. Valid hello (no reply) followed immediately by encrypted login; no plaintext password on wire
        with RecordingSocket(socket.create_connection(("127.0.0.1", port), timeout=5)) as clientSock:
            aesKey = os.urandom(32)
            sendMsg(clientSock, {"action": "hello", "key": security.wrapKey(aesKey)})

            noHelloReply = False
            clientSock.settimeout(0.05)
            try:
                leaked = clientSock.recv(1)
                noHelloReply = False
            except socket.timeout:
                noHelloReply = True

            clientSock.settimeout(5.0)
            sendSecure(
                clientSock,
                {"action": "login", "session": None, "data": adminLoginData()},
                aesKey,
            )
            resp = recvSecure(clientSock, aesKey)
            loginOk = (
                noHelloReply
                and isinstance(resp, dict)
                and resp.get("ok") is True
                and resp.get("data", {}).get("role") == "admin"
                and bool(resp.get("data", {}).get("session"))
            )
            check("login works right after hello with no hello reply", loginOk, resp)
            check("bytes sent do not contain 'admin123'", b"admin123" not in bytes(clientSock.sent))

            if loginOk:
                sendSecure(
                    clientSock,
                    {"action": "logout", "session": resp["data"]["session"], "data": {}},
                    aesKey,
                )
                recvSecure(clientSock, aesKey)

        # 3. A frame encrypted with the wrong key closes the connection
        with socket.create_connection(("127.0.0.1", port), timeout=5) as badKeySock:
            goodKey = os.urandom(32)
            wrongKey = os.urandom(32)
            sendMsg(badKeySock, {"action": "hello", "key": security.wrapKey(goodKey)})
            sendSecure(
                badKeySock,
                {"action": "login", "session": None, "data": adminLoginData()},
                wrongKey,
            )
            check("frame with wrong key closes the connection", closedWithoutReply(badKeySock))

        # 4. A first message that is not hello closes the connection
        with socket.create_connection(("127.0.0.1", port), timeout=5) as noHelloSock:
            sendMsg(
                noHelloSock,
                {"action": "login", "session": None, "data": adminLoginData()},
            )
            check("first message that is not hello closes the connection", closedWithoutReply(noHelloSock))
    finally:
        server.SECURE_CHANNEL = origMode
        listener.close()
        acceptThread.join(timeout=2)
        for t in threads:
            t.join(timeout=2)

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
