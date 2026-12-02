# Verification — Project 013

Observed with Python 3.12 and the pinned project-local environment. Evidence recorded at 2026-12-02T06:43:24.151990+00:00.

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

The [actual installed HTTP transcript](demo.txt) and rendered image use synthetic data.
Tests and demonstrations use only in-process or owned loopback services. Dependency
installation and vulnerability auditing are separate network-enabled development steps.
The reproducible quality commands are in README and `.github/workflows/ci.yml`.

Coverage measures in-process execution. Installed subprocess paths are verified
separately and are not added to the percentages. Uncovered defensive/error paths
remain visible in the generated coverage report; no arbitrary target was imposed.
Starlette emits an observed deprecation warning for its HTTPX-based TestClient
compatibility; the pinned supported combination passes and the warning is not
suppressed. Dependency versions are pinned, not hash locked. Audit results describe
known advisories at execution time and do not guarantee future vulnerability absence.

Public release, matching CI and consolidated portfolio/index evidence are recorded
in [project-report.md](project-report.md). Personal documentation review, code
walkthrough and the reserved independent challenge remain pending.
