# Architecture — Authentication Service

## Scope and responsibilities

This is a local educational authentication service for synthetic accounts. The
application factory accepts an explicit initialized database path, a UTC clock and
a monotonic clock. The supplied CLI binds to `127.0.0.1`; the project does not
deploy a public authentication server.

```mermaid
flowchart LR
    Client[Local client] --> HTTP[Body limit and sanitized error boundary]
    HTTP --> Models[FastAPI routes and Pydantic contracts]
    Models --> Auth[Authentication service]
    Auth --> Limit[Shared monotonic login budget]
    Auth --> Argon[Maintained Argon2id verification]
    Auth --> DB[Owned SQLite transactions]
    DB --> Users[(Accounts and password hashes)]
    DB --> Sessions[(Token digests and session state)]
```

Routes translate HTTP into service calls. Models validate the public request and
response shapes. The service coordinates password verification, token creation,
session checks and revocation. The database wrapper handles explicit format
verification, connection setup, transactions and closure. The HTTP boundary
limits incoming bytes and converts failures into static public errors.

The authentication helpers live in `service.py`: `AuthService`, `LoginThrottle`
and `token_digest`. `app.py` supplies the bounded bearer dependency and declares
OpenAPI security only for the protected account and logout endpoints.

## Input and public data

Usernames are printable ASCII, trimmed and lowercased before applying
`[a-z0-9_]{3,32}`. Registration and login use the same normalization. Passwords
contain 12–128 printable characters and preserve every supplied character,
including spaces. Trimming a password would silently change the credential.
Pydantic's secret wrapper helps avoid accidental representation, but the service
still needs explicit secret-safe error handling; masking a representation alone
does not sanitize every validation exception or logging path.

Public account models contain only the ID, normalized username and creation
timestamp. They exclude the password hash. Login has a separate response that
contains the raw token exactly once with its type and expiry. The token must not
be printed by demonstrations or copied into public documentation.

## Password hashing

The service delegates password hashing to `argon2-cffi==25.1.0` and selects
`RFC_9106_LOW_MEMORY` explicitly through `PasswordHasher.from_parameters`.
Argon2id uses 65,536 KiB of memory, three passes and parallelism four, with a
16-byte random salt and 32-byte hash. The library supplies each fresh salt.

The encoded hash contains algorithm/parameter/salt information needed for later
verification. It is stored as sensitive authentication data and excluded from
public account responses. Passwords are not encrypted for later retrieval and
are not stored in plaintext. See the maintained library's
[high-level API](https://argon2-cffi.readthedocs.io/en/stable/api.html).

The selected profile is the lower-memory recommendation from
[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4), not a claim that
one parameter set fits every production environment. This project makes no timing
or throughput benchmark claim. Password quality, server capacity and deployment
threats would need additional evaluation. There is no automatic rehash-policy
migration workflow in this MVP.

## Registration and login flow

Registration validates and normalizes input, creates an encoded password hash and
inserts the account with a UTC creation time. Uniqueness is enforced by storage;
the normalized username cannot identify two accounts. Duplicate registration
returns `409`, which intentionally reveals username availability in this local
exercise.

For a schema-valid login, the shared limiter first consumes an attempt. The
service looks up the normalized username. A known account uses its encoded hash;
an unknown account uses a dummy hash prepared for the same profile. Both failure
paths return the same generic `401` response.

Dummy verification prevents the obvious shortcut of skipping expensive work for
unknown accounts. It does not make database access, scheduling and response
processing perfectly constant-time. Tests should assert the relevant verification
path and public response, not claim exact equality of wall-clock durations.

After successful verification, the service creates a new session. Expensive
Argon2 work is kept outside SQLite write transactions so password verification
does not hold the single writer lock. Account/session writes still use explicit
transactions. A token is returned only after its session insertion succeeds.

## Opaque tokens and session lifecycle

`secrets.token_urlsafe(32)` obtains 32 cryptographically random bytes and encodes
them for transport. The unpadded representation is 43 characters and contains 256
bits of randomness. This uses the standard library's security-oriented generator,
not simulation randomness. See [Python secrets](https://docs.python.org/3.12/library/secrets.html).

The server stores only a SHA-256 digest of the raw token, along with its account
reference, creation/expiry timestamps and revocation state. The digest acts as a
lookup key; it is not accepted as an alternate bearer credential. SHA-256 is used
here because guessing the random token is already impractical at the specified
entropy. It would be inappropriate as the sole hash for guessable human passwords.

```mermaid
stateDiagram-v2
    [*] --> Active: Successful login
    Active --> Revoked: Logout
    Active --> Expired: UTC time reaches expiry
    Revoked --> [*]: Authentication denied
    Expired --> [*]: Authentication denied
```

Protected endpoints require the Authorization bearer header. Parsing rejects
duplicate headers, values over 64 characters and nonprintable values. Tokens must
contain 43 URL-safe characters, decode to 32 bytes and round-trip to the same
canonical encoding. The service hashes the validated ASCII token text, finds the
session and checks revocation and UTC expiry. Missing, invalid, expired or revoked
credentials receive `401` and a bearer authentication challenge.

Expiry is 30 minutes after issuance, with `now >= expires_at` invalid. Successful
access does not extend the deadline. Logout revokes only the presented session and
returns an empty `204`; replaying that token, including another logout, returns
`401`. Other sessions for the same account remain independent. Expired and revoked
records are retained; the service has no session-pruning or total-storage quota.

The raw token exists in client/server process memory while handling the request.
Digest-only database storage does not promise secure erasure of Python objects,
protection against a compromised process, or encrypted transport. This local
launcher uses HTTP, and these limitations are part of the operating scope.

## Shared login throttle

A lock protects one application-wide fixed-window budget: five schema-valid login
attempts per 60 seconds. The first valid attempt starts a window. Success, wrong
password and unknown-account attempts all count. Requests rejected by body/model
validation do not reach the limiter. At the boundary, the window resets on the
next valid attempt. Exhausted budget returns `429` with `Retry-After` rounded up
to the remaining interval.

The state is a small shared counter/window, not an unbounded map of attacker-chosen
usernames. Checking and consuming an attempt under the same lock prevents racing
requests from exceeding that instance's budget.

An injected monotonic clock measures elapsed time. It is separate from the UTC
clock used in persisted sessions, so wall-clock adjustments do not redefine the
limiter interval. Python documents this property of
[time.monotonic](https://docs.python.org/3.12/library/time.html#time.monotonic).

The design is deliberately process-local. Restarting or creating another instance
provides a fresh budget. Multiple workers do not share state. One client can use
the entire budget and prevent another from logging in. Fixed windows also allow
bursts on either side of a boundary. Registration is not login-throttled. These
limits must remain visible in any portfolio summary.

## SQLite ownership and lifecycle

The `users` table stores `id`, unique normalized `username`, `password_hash` and
`created_at`. The `sessions` table uses a 64-character lowercase hexadecimal
`token_digest` as its primary key, with `user_id`, `created_at`, `expires_at` and
nullable `revoked_at`. An index supports session lookup by user. The project
application marker is `0x5031300D` and schema version is `1`.

Account and session records are related with enforced foreign keys. SQL values
are parameterized. The database wrapper opens, uses and closes each connection
inside one synchronous operation. It enables foreign keys and a 5,000 ms busy
timeout on every connection, uses read transactions for consistent reads and
`BEGIN IMMEDIATE` for write operations. Exceptions roll back unfinished writes.

Initialization exclusively creates an owner-only `0600` file. Existing targets,
including empty files, are refused. Parents must be existing nonsymlink
directories, `..` is rejected, and database/SQLite companion files must be regular
and singly linked. On POSIX they must be current-user-owned and inaccessible to
group/other users. Initialization refuses preexisting reserved companion paths.

Normal opening first checks the project application ID, schema version and exact
schema through a read-only connection. Unexpected schema objects are rejected.
Later operations recheck file safety and device/inode identity before opening in
read/write mode without implicit creation. The markers prevent accidental database
mix-ups; they are not cryptographic trust evidence. The containing directory must
remain under the trusted operator's control because hostile filesystem races are
outside these checks' guarantees.

Python's connection context manager does not itself close connections, so explicit
closure is required. Manual transaction behavior and connection lifetimes are
documented in [Python 3.12 sqlite3](https://docs.python.org/3.12/library/sqlite3.html).

## Error handling, verification and scope

The body boundary counts actual received bytes and caps them at 16 KiB before JSON
model validation. Custom handlers use a stable
`{"error":{"code":"...","message":"..."}}` shape without raw validation
inputs, SQL messages, credentials or paths. Expected authentication failures are
ordinary controlled outcomes. Unexpected failures produce a generic public `500`.
The supplied launcher disables access logs. Demonstrations publish statuses and
sanitized public information only.

Successful login responses carry `Cache-Control: no-store` and
`Pragma: no-cache`. These headers discourage caching; they do not stop a client
from deliberately retaining or exposing its bearer credential.

Meaningful verification includes real library hash verification, unique salts,
generic known/unknown failure behavior, digest-only session storage, exact expiry
boundaries, revocation, throttle concurrency and reset boundaries, rollback and
installed-wheel loopback execution. Actual results belong in verification; this
document describes the design rather than asserting unrecorded test outcomes.

There is no password reset/change, MFA, OAuth, refresh tokens, role-based access,
public deployment, migration framework or backup workflow. This project has not
undergone an independent security audit. The reserved revoke-all-sessions operation
is absent and remains the independent learner challenge.
