# Project 013 — Authentication Service

**Local application verification: PASS. Publication and shared integration: pending verification.**
Personal documentation review, walkthrough and independent practice remain pending.

## Implemented endpoints and behavior

- GET /health, generated /openapi.json and local /docs.
- POST /auth/register and POST /auth/login with normalized ASCII usernames, exact validated passwords, unique salts and explicit RFC 9106 low-memory Argon2id parameters.
- Opaque session tokens with 256 bits of randomness are returned once; persistent storage holds only SHA-256 token digests, 30-minute UTC expiry and revocation state.
- GET /auth/me and POST /auth/logout use Authorization bearer credentials; logout revokes the presented session.
- Generic invalid-login responses and dummy password verification for unknown accounts; a shared five-attempt, 60-second login window returns 429 with Retry-After when exhausted.

## Database, architecture and safety

FastAPI routes and bounded Pydantic contracts call an authentication service with injected UTC and monotonic clocks. Maintained Argon2id handles password verification; SQLite stores encoded password hashes and related session digests/state through scoped connections and explicit transactions. A lock protects one bounded global login counter/window, and the HTTP boundary sanitizes errors.

- Use argon2-cffi's explicit RFC 9106 low-memory Argon2id profile: 64 MiB, three passes, parallelism four, 16-byte random salts and 32-byte hashes.
- Keep raw random tokens out of persistent storage; locate sessions by SHA-256 digest and enforce UTC expiry and per-session revocation.
- Use a locked global five-attempt login budget and an injectable monotonic clock; document restart bypass, shared-user denial and lack of multi-process coordination.
- Require exclusive owned-database initialization, bind the supplied server to 127.0.0.1, cap request bodies at 16 KiB and sanitize public errors and demonstrations.

## Actual quality evidence

| Check | Actual result |
|---|---|
| Ruff lint / formatting | Passed |
| Automated pytest tests | 48 passed |
| Statement coverage | 435/489 = 88.96% |
| Branch coverage | 77/106 = 72.64% |
| Combined coverage | 86.05% |
| Dependency consistency | No broken requirements |
| Vulnerability audit | Zero known findings across 57 pinned dependencies |
| Source distribution / wheel | Built successfully |
| Clean installed wheel | Passed outside the source checkout; isolated import and both entry points |
| Installed loopback HTTP smoke | Passed with actual local servers |

Tests include real Argon2id parameters and independent salts, known/unknown verification work, digest-only token persistence, expiry boundaries, revocation, account isolation, restart persistence, rollback and six synchronized competing login requests enforcing the five-attempt budget.


Actual clean installed-wheel HTTP demo verified registration (201), normalized duplicate rejection (409), indistinguishable incorrect/unknown login failures (401), successful login, authenticated profile, logout (204), revoked-token rejection and the sixth login attempt being throttled (429). Passwords, hashes and raw bearer tokens were withheld from the captured transcript.

See [verification.md](verification.md), [actual HTTP transcript](demo.txt) and
[demonstration image](demo.png). These results use synthetic data only.

## Learning artifacts and reserved challenge

Read [architecture.md](architecture.md) and [learning-guide.md](learning-guide.md).
The guide contains source-reading order, explanations, prediction/debugging
exercises and interview questions.

Reserved change: **Add a protected operation that revokes all active sessions for the current user.** It is deliberately not implemented.
No personal learning completion is claimed.

## Draft résumé evidence

Built a local FastAPI authentication service using maintained Argon2id password hashing, digest-stored opaque sessions, UTC expiry, per-session revocation and a synchronized process-local login throttle. Verified with 48 automated tests plus a clean installed-wheel loopback demonstration; personal learning remains pending.

Review this wording against personal understanding before using it. It describes
implemented evidence, not personal mastery or production experience.

## Limitations and release status

Trusted local synthetic use only; no independent security audit or production-readiness claim. The login budget is shared, single-process, reset by restart and bypassed by another instance; registration is not covered. Dummy verification does not guarantee identical timing, and registration conflicts expose username availability. No password reset/change, MFA, OAuth, refresh tokens, roles, public TLS deployment, automatic migrations, backups or retained-data quota. Python memory is not securely erased; path checks do not prevent hostile filesystem races. Revoke-all remains unimplemented.

Intended authorized repository: [davidkairu1999/013-authentication-service](https://github.com/davidkairu1999/013-authentication-service).
No local application blocker remains. Actual publication, matching CI, portfolio
deployment/live checks and index synchronization will be recorded after verification.
