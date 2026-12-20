# Secure Bank Management System (SBMS)

## What it is

A multi-threaded TCP socket server, interactive console client, and SQLite database for a small bank supporting `customer`, `teller`, and `admin` roles. This is **Stage 1** (tag `basic-v1`): passwords and wire messages are plain text on purpose for now, while security controls such as password hashing, TOTP, AES, and RSA come in later phases.

## Requirements

- Python 3.10+ (standard library only; no extra packages yet)

## Running

Run all commands from inside `sbms/`:

```bash
python seed.py
python server.py
python client.py
```

- `python seed.py` — creates `bank.db` and populates the demo users and opening customer accounts (safe to re-run).
- `python server.py` — listens on `0.0.0.0:5050`, handles each client in its own thread, manages sessions, and logs every request to `auditLog`.
- `python client.py` — starts the interactive menu client (`127.0.0.1:5050` by default). Flags:
  - `--host <host>` — server IP or hostname (default `127.0.0.1`)
  - `--port <port>` — server TCP port (default `5050`)
  - `--mock` — use canned responses with no server needed
  - `--wire` — print every JSON request and response sent/received (for the Wireshark comparison)
- `python testFlow.py [host] [port]` — runs the integration checklist against a seeded, running server (defaults to `127.0.0.1` `5050`; exit code `0` means all checks passed).

To reset the database, stop the server, delete `bank.db*` (`bank.db`, `bank.db-wal`, `bank.db-shm`), and run `python seed.py` again.

## Demo accounts

| Username | Password | Role | Notes |
| --- | --- | --- | --- |
| `admin` | `admin123` | `admin` | System administrator |
| `teller1` | `teller123` | `teller` | Bank teller |
| `ali` | `ali123` | `customer` | One 10-digit account with Rs 50,000 |
| `sara` | `sara123` | `customer` | One 10-digit account with Rs 50,000 |

## What each role can do

- **Customer**: view own accounts (`myAccounts`), check balance (`viewBalance`), deposit (`deposit`), withdraw (`withdraw`), transfer whole-rupee amounts (`transfer`), and view newest-first transaction history (`history`) on their own accounts.
- **Teller**: open an account for a new customer with a CNIC and initial deposit (`openAccount`), and view any account's balance (`viewBalance`).
- **Admin**: create users (`createUser`), list all users without passwords (`listUsers`), change a user's role (`changeRole`), and view recent audit log entries (`viewAuditLog`).

## Files

- `protocol.py` (shared) — 4-byte big-endian length-prefixed UTF-8 JSON framing (`sendMsg`, `recvExact`, `recvMsg`).
- `server.py` (Abdullah) — TCP socket server on `0.0.0.0:5050`, session token management, handler dispatch, and audit logging.
- `database.py` (Rayan) — SQLite (`bank.db` in WAL mode) schema and helpers for `users`, `accounts`, `transactions`, and `auditLog`.
- `seed.py` (Rayan) — initializes `bank.db` and seeds the demo users and customer accounts.
- `bankHandlers.py` (Shifa) — role- and ownership-checked banking handlers (`openAccount`, `myAccounts`, `viewBalance`, `deposit`, `withdraw`, `transfer`, `history`).
- `authHandlers.py` (Muskan) — authentication and admin handlers (`login`, `logout`, `createUser`, `listUsers`, `changeRole`, `viewAuditLog`).
- `testFlow.py` (Muskan) — automated integration test suite covering concurrent clients, auth, roles, transactions, ownership, logout, and audit logging.
- `client.py` (Laibah) — interactive role-based console client supporting `--host`, `--port`, `--mock`, and `--wire`.

## Two machines

Run `python server.py` on the server machine and allow TCP port `5050` through its firewall, then run `python client.py --host <server IP>` on the client machine.
