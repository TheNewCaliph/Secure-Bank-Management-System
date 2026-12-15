import json, struct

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