# Learning guide — Authentication Service

Documentation review, personal source walkthrough and independent practice are
all **pending**. This project provides an educational implementation to inspect;
it does not establish personal mastery or production security readiness.

## Important new concepts

Authentication answers which account a client has proved control over. After
checking a password, the server issues a temporary bearer credential so the client
does not have to resend its password for every protected request. Authorization
would decide what that account may do; roles and permissions are outside this
project's scope.

| Concept | Concrete example |
| --- | --- |
| Password hashing | Argon2id verifies a password without storing the plaintext |
| Salt | A fresh random salt makes equal passwords produce different encoded hashes |
| Work factor | Memory and computation increase the cost of password guessing |
| Opaque session | The token is random data; account and expiry information stay on the server |
| Bearer credential | Possession of the raw token is enough to authenticate a request |
| Token digest | SHA-256 identifies a high-entropy random token without persisting the raw token |
| Expiry | A session stops authenticating at its stored UTC deadline |
| Revocation | Logout invalidates the current session before its deadline |
| Comparable verification | Unknown accounts still perform a dummy password-hash verification |
| Login throttling | A bounded shared counter limits valid login requests in one process |
| Two kinds of clocks | UTC expresses persistent instants; monotonic time measures elapsed intervals |

Password hashing and token hashing solve different problems. Human-chosen
passwords may be guessable, so verification deliberately uses a costly algorithm.
A securely generated token contains 256 bits of randomness, so a fast digest is
appropriate for locating it in storage. Do not replace password hashing with
SHA-256 or invent your own cryptographic construction.

## Source-reading order

1. Read the README's API and limitations sections. Run the supplied sanitized
   demonstration against its own synthetic database; do not print credentials.
2. Read `src/auth_service/models.py`. Identify normalized usernames, exact password
   handling and the public response fields. Find which data cannot appear in a
   response model.
3. Read the hashing and `token_digest` helpers in `src/auth_service/service.py`.
   Locate the explicit Argon2id profile, fresh salt generation and cryptographically
   secure token source.
4. Read `AuthService` in the same module. Trace registration, known-account login and
   unknown-account login separately. Find the dummy verification path.
5. Read session lookup and logout. Follow digest lookup, expiry and revocation.
6. Read `LoginThrottle` in the same module. Identify its lock, shared budget, monotonic clock and
   reset behavior. Explain what is stored and why its memory use is bounded.
7. Read `src/auth_service/database.py`. Inspect account/session relationships and
   transaction boundaries, including which expensive work happens outside locks.
8. Read `app.py`, `http_support.py` and `cli.py`. Connect the service to HTTP,
   bounded requests, sanitized errors and explicit loopback configuration.
9. Read the tests and packaging/demo scripts. Find how fake clocks and concurrent
   requests test behavior without publishing secrets or relying on timing guesses.

## Explain a login without exposing its values

Use field names and state transitions, never an actual password, encoded hash,
token or token digest in notes or screenshots.

The request is bounded and validated. The username is normalized, while the
password is kept exact. The shared limiter decides whether this valid attempt may
proceed. The service loads the account's stored password hash or selects its dummy
hash for an unknown account. A failed verification returns a generic invalid-login
result.

After successful verification, the service generates a random token, stores only
its digest with the account reference and UTC session timestamps, and returns the
raw token once. A protected request presents that token through the Authorization
header. The server hashes it, finds the session and checks expiry/revocation before
returning public account information.

Explain why the dummy path reduces one obvious distinction but does not prove
perfect constant-time behavior. Also explain why registration conflicts may still
reveal that a normalized username is already registered.

## Prediction exercises

Write expected statuses and state changes before running the supplied tests or
creating a private synthetic exercise. Never capture actual secret values.

1. Register two usernames that normalize to the same value. Should both accounts
   be created?
2. Compare a password with leading/trailing spaces to the same text with those
   spaces removed. Why must password validation avoid silent trimming?
3. Register separate synthetic accounts with equal passwords. Predict whether the
   stored encoded hashes match, without displaying either hash.
4. Try a wrong password for a known account and a password for an unknown account.
   Which public response characteristics should match?
5. Send five schema-valid login attempts, mixing success and failure. What happens
   to the next attempt inside the same limiter interval?
6. Have different accounts make requests. Why do they share the limiter budget?
7. Log in twice. Should the two sessions have the same raw token? Does logging out
   one automatically revoke the other?
8. Set the injected UTC clock just before, exactly at and after session expiry.
   Predict whether the session authenticates at each point.
9. Move the UTC clock while leaving the monotonic clock unchanged. Which time-based
   rule should be affected? Then reverse the experiment.
10. Restart the application. Predict which session state persists and which login
    limiter state resets.

## Debugging exercises

Use isolated synthetic databases. Inspect booleans, counts and response status
codes rather than printing secret values.

1. **Normalization:** inspect the normalization function and duplicate-account
   test. Explain why registration and login must agree on the normalized key.
2. **Salt behavior:** make a test compare encoded hashes for inequality and verify
   both successfully. A passing assertion is sufficient evidence; do not print
   either hash.
3. **Dummy verification:** inspect a spy or injected wrapper around verification.
   Confirm the unknown-account path still performs a verification operation.
   Avoid fragile wall-clock equality assertions.
4. **Digest-only storage:** locate the session insertion and compare its digest to
   a privately computed digest in an assertion. Do not query and print the row.
5. **Expiry boundary:** find the comparison operator used at the exact deadline.
   Explain how an off-by-one boundary would change the result.
6. **Limiter concurrency:** identify the critical section around checking and
   consuming the shared budget. Explain why a check outside the lock could let
   simultaneous requests exceed the limit.
7. **Rollback:** follow a failed session insertion. Verify that failure does not
   publish a usable token whose server-side session was never committed.
8. **Error leakage:** send invalid synthetic request values and use assertions to
   confirm they do not appear in public error responses or captured logs.
9. **Installed execution:** inspect the wheel verification's external working
   directory and isolated import. Explain why editable-install tests alone are
   insufficient packaging evidence.

## Interview questions

- Why use Argon2id for passwords and SHA-256 for random session tokens?
- What do memory cost, passes, parallelism, salt length and hash length mean?
- Why let the maintained library generate the salt?
- Why normalize usernames but preserve password characters exactly?
- What information does an encoded Argon2 hash contain?
- What does comparable dummy verification achieve, and what does it not prove?
- Why is a bearer token sensitive even when it contains no readable account data?
- Why can a stored token digest be used for lookup without becoming the bearer
  credential accepted by the API?
- How do expiry and revocation differ?
- Why separate a monotonic limiter clock from persistent UTC session times?
- Why does a global single-process limiter have denial-of-service and restart
  bypass limitations?
- Why should password hashing avoid holding a SQLite write transaction open?
- What would require additional design before exposing an authentication service
  beyond a trusted local demonstration?

## Reserved independent challenge — unimplemented

Add a protected operation that revokes every active session for the current user.
The present logout operation handles only the presented session; revoke-all is
reserved for your independent work.

Define the endpoint, response and behavior when it is repeated. Decide whether
the presenting session is included and how the operation interacts with a
concurrent login. Document the transaction boundary and the exact meaning of
"all" at that boundary.

Use existing authenticated identity rather than accepting an arbitrary account ID
from the client. Add focused tests proving that multiple sessions of the same
account become unusable, another account's sessions stay valid, expired/revoked
sessions behave consistently and race behavior matches your documented choice.
Keep demonstrations sanitized and run the quality and installed-wheel checks.

## Personal learning record

| Activity | Status | Evidence to add after completion |
| --- | --- | --- |
| Documentation review | Pending | Your explanation of the credential lifecycle |
| Personal source walkthrough | Pending | Your trace of hashing, login, lookup and revocation |
| Independent change | Pending | Your revoke-all implementation and focused tests |

The project may be **Implemented** after engineering release verification.
**Completed** requires genuine verification of these personal learning activities.

## Primary references

- [argon2-cffi high-level password hashing API](https://argon2-cffi.readthedocs.io/en/stable/api.html)
- [RFC 9106 Argon2 parameter recommendations](https://www.rfc-editor.org/rfc/rfc9106.html#section-4)
- [Python secrets](https://docs.python.org/3.12/library/secrets.html)
- [Python time.monotonic](https://docs.python.org/3.12/library/time.html#time.monotonic)
- [FastAPI error handling](https://fastapi.tiangolo.com/tutorial/handling-errors/)
- [SQLite transactions](https://www.sqlite.org/lang_transaction.html)
