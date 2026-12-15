# Secure Bank Management System (SBMS)

A socket-based bank system: a Python server, a console client and a SQLite database. Security controls are added in later phases.

## Who owns what

| File | Owner | Branch |
|---|---|---|
| server.py | Abdullah | server |
| database.py, seed.py | Rayan | database |
| bankHandlers.py | Shifa | bankHandlers |
| authHandlers.py, testFlow.py, sbms/README.md | Muskan | authHandlers |
| client.py | Laibah | client |
| protocol.py | shared, nobody edits it | — |

## Rules

- Work only on your own branch and touch only your own files.
- Merge into `main` through a pull request.
- Don't change a name, field or function signature in the shared contract without telling the group first.

Setup and run instructions: see [sbms/README.md](sbms/README.md).