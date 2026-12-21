# Secure Bank Management System (SBMS)

A small client-server bank in Python: a socket server, a console client and a
SQLite database. Customers, tellers and an admin manage accounts and money.

* **Stage 1 (`basic-v1`)**: the basic system, no security controls.
* **Stage 2 (this version)**: security controls on top: bcrypt passwords, TOTP
  codes at login and for large transfers, login lockout and alerts, server-side
  role checks, AES-encrypted fields, signed transfers and signed receipts.
* **Stage 3**: evidence (Nmap, Wireshark, attack demos), report and presentation.

This is an educational prototype, not production banking software.

## Requirements

* Python 3.8 or newer
* The packages in `requirements.txt` (`bcrypt`, `pyotp`, `cryptography`):

  ```
  pip install -r requirements.txt
  ```
* An authenticator app (Google Authenticator, Authy, ...) if you log in by hand.

## Files

| File | Purpose |
| --- | --- |
| `protocol.py` | Message framing: 4-byte length + JSON (shared) |
| `security.py` | Hashing, TOTP, AES, RSA helpers (shared) |
| `setupKeys.py` | Creates the `keys/` folder (bank key pair, database and HMAC keys) |
| `server.py` | Socket server, sessions, role checks, audit logging |
| `database.py` | SQLite layer and schema (`bank.db`) |
| `seed.py` | Creates the demo users and accounts |
| `bankHandlers.py` | Banking actions (deposit, withdraw, transfer, ...) |
| `authHandlers.py` | Login, logout, registerKey and admin actions |
| `client.py` | Console client with customer, teller and admin menus |
| `testFlow.py` | Automatic integration test (Stage 1 + Stage 2 checklists) |

`keys/` and `bank.db` are created locally. **Never commit either one.**

## Setup and running

Run everything from the `sbms/` folder.

1. **Create the keys** (once; this makes the `keys/` folder):

   ```
   python setupKeys.py
   ```

2. **Create the database and demo data** (safe to run more than once):

   ```
   python seed.py
   ```

3. **Start the server** (listens on `0.0.0.0:5050`; leave it running):

   ```
   python server.py
   ```

   If it prints a `WARNING` that `bankHandlers` or `authHandlers` was not
   loaded, that file is missing or broken, and its actions return `BAD_REQUEST`.

4. **Start a client** (connects to `127.0.0.1:5050` by default):

   ```
   python client.py
   ```

5. **Run the integration test** (server must be running, same folder as `bank.db`
   and `keys/`):

   ```
   python testFlow.py                # 127.0.0.1:5050
   python testFlow.py <host> <port>
   ```

   It prints `PASS`/`FAIL` per check and exits 0 only if all pass. It creates
   uniquely named users each run, so it can be repeated. To start clean, stop the
   server, delete `bank.db`, and run `seed.py` again.

## Demo accounts and one-time codes

| Username | Password | Role | Account |
| --- | --- | --- | --- |
| `admin` | `admin123` | admin | none |
| `teller1` | `teller123` | teller | none |
| `ali` | `ali123` | customer | Rs 50,000 |
| `sara` | `sara123` | customer | Rs 50,000 |

Every user also has a TOTP secret. A login needs the password **and** the current
6-digit code (30-second step, one step of clock drift allowed).

* **New users:** when an admin creates a user, or a teller opens an account, the
  response contains an `otpSecret`. It is shown **once**: add it to the
  authenticator app straight away.
* **Demo users (lab only):** read the secret from the database, then add it to the app:

  ```
  python -c "import database; print(database.getUserByUsername('admin')['totpSecret'])"
  ```

## Login security rules

* **Lockout:** 5 failed logins (wrong password or wrong code) lock the account for
  15 minutes. While locked, every attempt returns `ACCOUNT_LOCKED`, even with the
  right password and code. A successful login resets the failure count.
* **Missing code:** a correct password with no code returns `OTP_REQUIRED`. This is
  not counted as a failure.
* **Alerts:** each failed login and each lockout creates a security alert for the
  account owner (denied attempts on a customer's account do too). The owner sees
  them in the `alerts` list of their next successful login, and they are then
  marked as read.
* **Large transfers:** a transfer above Rs 100,000 also needs a valid code (`otp`).
* **Signed transfers:** every user registers a public key with `registerKey`; the
  client signs each transfer with the matching private key.

## What each role can do

| Role | Actions |
| --- | --- |
| Anyone | `login` |
| Any logged-in user | `logout`, `registerKey` |
| Admin | `createUser`, `listUsers`, `changeRole`, `viewAuditLog` |
| Teller | `openAccount`, `viewBalance` (any account) |
| Customer | `myAccounts`, `viewBalance` (own), `deposit`, `withdraw`, `transfer`, `history` (own) |

Amounts are whole rupees. Accounts are always referred to by `accountNo`.

## Protocol summary

* Server: `0.0.0.0`, port `5050`. Every message is a JSON object sent as a
  4-byte big-endian length followed by the JSON bytes (`protocol.py`).
* Request: `{"action": "deposit", "session": "<token or null>", "data": {...}}`
* Success: `{"ok": true, "data": {...}}`
* Failure: `{"ok": false, "error": "<CODE>"}`
* Error codes (eleven): `BAD_REQUEST`, `NOT_LOGGED_IN`, `ACCESS_DENIED`,
  `INVALID_LOGIN`, `NOT_FOUND`, `INSUFFICIENT_FUNDS`, `DUPLICATE_USER`,
  `OTP_REQUIRED`, `INVALID_OTP`, `ACCOUNT_LOCKED`, `BAD_SIGNATURE`.
* The server creates the session token on login (returned as `data["session"]`),
  rejects any other action without a valid session, and writes one audit row per
  request. Passwords and one-time codes are never written to the audit log.

## Troubleshooting

* **`Address already in use`**: another server is still running on port 5050; stop it.
* **Everything returns `BAD_REQUEST`**: check the server's startup output for a
  `WARNING` about a handler file that failed to load (for example a missing package).
* **`ModuleNotFoundError: bcrypt / pyotp / cryptography`**: run `pip install -r requirements.txt`.
* **`INVALID_LOGIN` for a demo user**: run `python seed.py` first.
* **`INVALID_OTP` with a code that looks right**: the computer's clock is off by
  more than 30 seconds; turn on automatic time sync.
* **`ACCOUNT_LOCKED`**: wait 15 minutes. In the lab you can clear it by deleting
  `bank.db` and running `seed.py` again.
* **testFlow says the demo users have no TOTP secret**: run the Stage 2 `seed.py`
  on a fresh `bank.db`.
* **Locked database**: close other programs that have `bank.db` open.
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
