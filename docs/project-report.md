# Project 013/100 — Authentication Service

**Result: PASS. Curriculum status: Implemented. Personal learning: pending.**

This report records verified application publication and the consolidated 011–020 portfolio/index integration. It does not claim personal mastery or completion. Local verification: 2026-12-02T06:43:24.151990+00:00. Live portfolio verification: 2026-12-02T08:04:35.912Z.

## Repository and verified application release

- Public repository: [013-authentication-service](https://github.com/davidkairu1999/013-authentication-service). Owner: `davidkairu1999`; default branch: `main`.
- Application release SHA: `48e144dedb511d7b0f8965c92733330a0a4ed221`.
- Matching successful application CI: [run 46826928037](https://github.com/davidkairu1999/013-authentication-service/actions/runs/46826928037).
- Published file hashes matched the local release tree; the release working tree was clean and synchronized.

This report is an evidence-only follow-up to that tested application release. The consolidated batch handoff records the final report commit and its matching CI after publication.

## Implemented endpoints and features

- GET /health, generated /openapi.json and local /docs.
- POST /auth/register and POST /auth/login with normalized ASCII usernames, exact validated passwords, unique salts and explicit RFC 9106 low-memory Argon2id parameters.
- Opaque session tokens with 256 bits of randomness are returned once; persistent storage holds only SHA-256 token digests, 30-minute UTC expiry and revocation state.
- GET /auth/me and POST /auth/logout use Authorization bearer credentials; logout revokes the presented session.
- Generic invalid-login responses and dummy password verification for unknown accounts; a shared five-attempt, 60-second login window returns 429 with Retry-After when exhausted.

## Architecture, data design and safety

FastAPI routes and bounded Pydantic contracts call an authentication service with injected UTC and monotonic clocks. Maintained Argon2id handles password verification; SQLite stores encoded password hashes and related session digests/state through scoped connections and explicit transactions. A lock protects one bounded global login counter/window, and the HTTP boundary sanitizes errors.

- Use argon2-cffi's explicit RFC 9106 low-memory Argon2id profile: 64 MiB, three passes, parallelism four, 16-byte random salts and 32-byte hashes.
- Keep raw random tokens out of persistent storage; locate sessions by SHA-256 digest and enforce UTC expiry and per-session revocation.
- Use a locked global five-attempt login budget and an injectable monotonic clock; document restart bypass, shared-user denial and lack of multi-process coordination.
- Require exclusive owned-database initialization, bind the supplied server to 127.0.0.1, cap request bodies at 16 KiB and sanitize public errors and demonstrations.

## Engineering challenges

- Separating expensive password verification from short database write transactions while preserving successful session creation semantics.
- Reducing the obvious unknown-account verification shortcut without claiming perfectly constant-time behavior.
- Synchronizing a bounded login budget across simultaneous requests while keeping its process-local and shared-budget limitations explicit.
- Capturing useful authentication evidence without publishing passwords, encoded hashes or bearer tokens.

## Actual verification

| Check | Actual result |
|---|---|
| Python / packaging | Python 3.12; independent src package; console and module entry points |
| Automated tests | 48 passed |
| Statement coverage | 435/489 = 88.96% |
| Branch coverage | 77/106 = 72.64% |
| Combined coverage | 86.05% |
| Ruff lint and formatting | Passed |
| Dependency consistency | Passed |
| Pinned dependency audit | Zero known findings across 57 dependencies at execution time |
| Source distribution and wheel | Built successfully |
| Clean installed wheel outside checkout | Passed; isolated import and both entry points |
| Installed loopback HTTP demonstration | Passed, including expected negative outcomes |

Tests include real Argon2id parameters and independent salts, known/unknown verification work, digest-only token persistence, expiry boundaries, revocation, account isolation, restart persistence, rollback and six synchronized competing login requests enforcing the five-attempt budget.


Actual clean installed-wheel HTTP demo verified registration (201), normalized duplicate rejection (409), indistinguishable incorrect/unknown login failures (401), successful login, authenticated profile, logout (204), revoked-token rejection and the sixth login attempt being throttled (429). Passwords, hashes and raw bearer tokens were withheld from the captured transcript.

The [actual HTTP transcript](demo.txt) and [rendered demonstration](demo.png) use synthetic fixtures. Tests use only in-process or owned loopback services. Coverage measures in-process paths; installed subprocess checks are recorded separately. Dependency auditing is time-specific and does not guarantee future vulnerability absence. See [verification.md](verification.md) for reproducible evidence and observed dependency warnings.

## Shared publication evidence

- Portfolio commit: `d1c5e692689a43611433dc12d4ea55333dbfb836`.
- Successful validation/deployment: [run 46837738101](https://github.com/davidkairu1999/davidkairu1999.github.io/actions/runs/46837738101).
- Local checks: npm ci, lint, TypeScript, 73 unit/component tests, production build and 20 browser/accessibility tests passed.
- [Live portfolio](https://davidkairu1999.github.io/#project100): all ten new records rendered Implemented with their verified source links and matching demonstration-image hashes. No browser errors or external browser requests were observed.
- Master index commit: `7d666495f7c0a36f7cf656879f1cf01423058bc4`. [Published index](https://github.com/davidkairu1999/project100-index): remote README bytes matched the local file.
- Curriculum totals: **20 Implemented / 100; 0 Completed / 100**. Project 000 is excluded.
- Original 100 IDs, titles, levels and ordering were preserved, along with earlier progress records and learning flags. Projects 001–010, ancestor/profile repositories, global Git/authentication configuration and unrelated projects were not modified by this batch.

## Learning artifacts and reserved independent practice

Read [architecture.md](architecture.md), [learning-guide.md](learning-guide.md), [verification.md](verification.md) and [demo.txt](demo.txt). The guide contains concepts, source-reading order, prediction/debugging exercises and interview questions.

Reserved challenge: **Add a protected operation that revokes all active sessions for the current user.** This feature is deliberately unimplemented.

Documentation review, personal code walkthrough and independently implemented change remain **pending**; corresponding portfolio flags remain false.

## Draft résumé evidence

Built a local FastAPI authentication service using maintained Argon2id password hashing, digest-stored opaque sessions, UTC expiry, per-session revocation and a synchronized process-local login throttle. Verified with 48 automated tests plus a clean installed-wheel loopback demonstration; personal learning remains pending.

Review this draft against personal understanding before using it. It records implemented evidence, not independent mastery or production experience.

## Limitations and blockers

Trusted local synthetic use only; no independent security audit or production-readiness claim. The login budget is shared, single-process, reset by restart and bypassed by another instance; registration is not covered. Dummy verification does not guarantee identical timing, and registration conflicts expose username availability. No password reset/change, MFA, OAuth, refresh tokens, roles, public TLS deployment, automatic migrations, backups or retained-data quota. Python memory is not securely erased; path checks do not prevent hostile filesystem races. Revoke-all remains unimplemented.

No application, publication or shared-integration blocker remains. Personal learning and the reserved challenge remain pending. Project 021 was not started.
