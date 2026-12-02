# Project 013 — Authentication Service

A local educational FastAPI service for registering synthetic accounts, verifying
passwords and managing expiring sessions. It uses maintained Argon2id password
hashing, opaque random bearer tokens and explicit SQLite persistence.

Quality and release evidence are recorded in [verification](docs/verification.md)
and the [project report](docs/project-report.md). Documentation review, personal
source walkthrough and independent practice remain **pending**. This is not a
production authentication system or an independently security-audited service.

## Install with Python 3.12

From the repository root:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pip install --no-build-isolation -e .
auth-service --version
```

Runtime dependencies are FastAPI, Pydantic, Uvicorn and `argon2-cffi==25.1.0`;
SQLite uses Python's standard library. Development requirements pin the dependency
environment. `auth-service --help` and `python -m auth_service --help` expose the
same interface.

To install a built wheel separately:

```bash
python -m build --no-isolation
python3.12 -m venv .qa/wheel-venv
.qa/wheel-venv/bin/python -m pip install --constraint requirements-dev.txt dist/project100_authentication_service-1.0.0-py3-none-any.whl
.qa/wheel-venv/bin/python -m auth_service --version
```

## Initialize and run

Use a new database filename inside a directory you control. Initialization refuses
an existing file, including an empty file. Serving requires an initialized Project
013 database and does not adopt unrelated databases.

```bash
mkdir -p .local-data
auth-service init-db --database "$PWD/.local-data/auth.sqlite3"
auth-service serve --database "$PWD/.local-data/auth.sqlite3" --port 8013
```

The supplied launcher binds only to `127.0.0.1`. Port `8013` is the default; an
explicit port must be between `1024` and `65535`. Later starts reuse the same
database with `serve`. Stop with Ctrl-C.

The following public requests contain no credentials:

```bash
curl -i http://127.0.0.1:8013/health
curl --fail http://127.0.0.1:8013/openapi.json
```

Interactive API documentation is at <http://127.0.0.1:8013/docs>. It is a local
development page, not a hosted demonstration.

## Run the sanitized demonstration

Use the supplied script to exercise the authentication flow with synthetic
credentials kept in memory. It captures sanitized results instead of publishing
passwords, hashes or bearer values:

```bash
mkdir -p .qa
python scripts/demo.py --output .qa/demo.txt
```

[The published transcript](docs/demo.txt) records actual sanitized execution.
For your own interactive client, obtain a synthetic password through Python's
`getpass`, retain the returned token in memory and report only expected statuses
or public account fields. Do not paste credentials into shell arguments,
environment variables, URLs, screenshots or committed scripts. Never print the
login response body: it contains the raw token. Python memory is not securely
erased merely by deleting a variable.

## API contract

| Method and path | Request | Success |
| --- | --- | --- |
| `GET /health` | No credentials | `200`, database health |
| `POST /auth/register` | JSON username and password | `201`, public account |
| `POST /auth/login` | JSON username and password | `200`, token metadata and one raw token |
| `GET /auth/me` | Authorization bearer header | `200`, public account |
| `POST /auth/logout` | Authorization bearer header | `204`, empty body |

Registration and login accept exactly two fields:

| Field | Rule |
| --- | --- |
| `username` | Printable ASCII, trimmed and lowercased; normalized value matches `[a-z0-9_]{3,32}` |
| `password` | Exactly the supplied 12–128 printable characters; never trimmed or lowercased |

Unknown fields and invalid values return `422`. A username already registered
after normalization returns `409`. Public account responses contain only `id`,
`username` and timezone-aware UTC `created_at`; password hashes are never included.

Successful login returns `token`, `token_type` (the string `bearer`) and UTC
`expires_at`. The token is 32 random bytes encoded as an unpadded URL-safe string,
providing 256 bits of randomness. The raw token is returned once for that new
session and is not stored in the database. Login again creates another session.
Successful login responses include `Cache-Control: no-store` and
`Pragma: no-cache` to discourage client/intermediary caching.

Protected requests carry the token in the Authorization header using the bearer
scheme. They do not accept it through query strings or cookies. A session expires
30 minutes after issuance; requests at or after `expires_at` are unauthorized.
Access does not extend its deadline. Logout revokes only the presented session.
Reusing that session afterward, including repeating logout, returns `401`.
Duplicate Authorization headers, headers over 64 characters, nonprintable header
values and noncanonical token encodings are rejected.

Missing, malformed, expired or revoked bearer credentials return `401` with a
`WWW-Authenticate: Bearer` challenge. A wrong password and an unknown account use
the same generic invalid-login response. Unknown accounts still perform dummy
password-hash verification; this is not a guarantee of identical timing.

## Login budget

One application instance permits **five schema-valid login attempts per 60-second
fixed window**, shared across all usernames. The first valid attempt starts the
window. Successful logins, wrong passwords and unknown accounts consume the same
budget; requests rejected by model validation do not. A lock protects checking
and consuming the budget against simultaneous requests.

Further attempts receive `429` with `Retry-After` rounded up to the remaining
seconds. At the window boundary, a new window can begin. The injected monotonic
clock measures this interval independently of UTC session timestamps.

The budget is deliberately simple and bounded in memory. It resets on application
restart, is not shared between processes, and lets one client consume the budget
for everyone. Fixed windows permit bursts near a boundary. Registration is not
covered by this login limiter. It is an educational control, not complete abuse
prevention or resource-exhaustion protection.

## Passwords, sessions and storage

`PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)` selects Argon2id with:

| Parameter | Value |
| --- | --- |
| Memory cost | 65,536 KiB, or 64 MiB |
| Passes | 3 |
| Parallelism | 4 |
| Random salt length | 16 bytes |
| Hash length | 32 bytes |

The maintained library generates a fresh salt for each password. Only its encoded
hash is stored. These explicit parameters follow the
[argon2-cffi profile](https://argon2-cffi.readthedocs.io/en/stable/api.html) and the
lower-memory recommendation in [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4).
No hardware benchmark or universal suitability claim is made.

Sessions store a SHA-256 token digest, account reference, timestamps and revocation
state. A fast digest is appropriate for an already high-entropy random token;
human passwords require the deliberately expensive password hash. The database
does not contain plaintext passwords or raw session tokens.

Initialization is exclusive, with owner-only permissions and project-specific
schema markers. Opening verifies file safety and schema identity. Each operation
uses a scoped connection with parameterized SQL and explicit transactions. Read
[architecture](docs/architecture.md) for the full credential lifecycle and limits.

## Errors and verification

Errors use `{"error":{"code":"...","message":"..."}}` with static public
messages. Besides `401`, `409`, `422` and `429`, oversized bodies return `413`,
unavailable storage returns `503` and unexpected failures return generic `500`.
Bodies are capped at 16 KiB before model validation, including streamed bodies.
The launcher disables access logs; request values and exception details are not
included in public errors.

```bash
mkdir -p .qa
python -m ruff check .
python -m ruff format --check .
python -m pytest --cov=auth_service --cov-branch --cov-report=term-missing --cov-report=json --cov-report=xml
python -m pip check
python -m pip_audit --disable-pip --no-deps -r requirements-dev.txt
python -m build --no-isolation
python scripts/verify_wheel.py
# Optional: capture a fresh sanitized demonstration.
python scripts/demo.py --output .qa/demo.txt
```

Tests use synthetic accounts, isolated databases and injected clocks. Actual
counts, statement/branch coverage, dependency audit, clean-wheel checks, installed
loopback execution and published CI results are recorded in verification. A
dependency vulnerability audit is not an independent application security audit.

## Scope and pending learning

This service is limited to trusted local synthetic use. It has no password
reset/change, MFA, OAuth, refresh tokens, roles, public TLS deployment, automatic
migrations, backup workflow or total retained-account/session quota. Registration
conflicts reveal username availability. Expired/revoked session rows may remain in
storage. SQLite serializes writers, and file checks do not defend against hostile
concurrent filesystem replacement. Local HTTP does not encrypt transport.

The reserved independent challenge is **revoking all active sessions for the
current user**. It remains unimplemented. The
[learning guide](docs/learning-guide.md) provides reading order, prediction and
debugging exercises, interview questions and challenge requirements. All personal
learning flags remain pending. Project code is under the [MIT license](LICENSE).
