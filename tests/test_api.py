"""Auth behavior with masked tokens and boolean-only sensitive assertions."""

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from auth_service.app import create_app


def credentials(username, password):
    return {"username": username, "password": password.get_secret_value()}


def register(client, password, username="synthetic_user"):
    response = client.post("/auth/register", json=credentials(username, password))
    assert response.status_code == 201, "Synthetic registration must succeed."
    body = response.json()
    public_contract = set(body) == {"id", "username", "created_at"}
    assert public_contract, "Registration must return public user fields only."
    return body


def login(client, password, username="synthetic_user"):
    response = client.post("/auth/login", json=credentials(username, password))
    assert response.status_code == 200, "Synthetic login must succeed."
    body = response.json()
    login_contract = set(body) == {"token", "token_type", "expires_at"}
    assert login_contract, "Login response contract is incorrect."
    assert body["token_type"] == "bearer"
    return SecretStr(body["token"]), body["expires_at"]


def authorization(token):
    return {"Authorization": "Bearer " + token.get_secret_value()}


def assert_error(response, status):
    assert response.status_code == status
    body = response.json()
    contract = set(body) == {"error"} and set(body["error"]) == {"code", "message"}
    assert contract, "Errors must use the public envelope."


def test_health_docs_registration_normalization_and_duplicate(client, password, clock):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/docs").status_code == 200
    paths = client.get("/openapi.json").json()["paths"]
    assert {"/auth/register", "/auth/login", "/auth/me", "/auth/logout"} <= set(paths)
    user = register(client, password, "  Synthetic_User  ")
    assert user["username"] == "synthetic_user"
    created = datetime.fromisoformat(user["created_at"])
    assert created == clock.value and created.utcoffset() == timedelta(0)
    response = client.post(
        "/auth/register", json=credentials("SYNTHETIC_USER", password)
    )
    assert_error(response, 409)
    assert client.get("/auth/revoke-all-sessions").status_code == 404


@pytest.mark.parametrize(
    "case",
    [
        "short-username",
        "long-username",
        "nonascii-username",
        "punctuation-username",
        "short-password",
        "long-password",
        "control-password",
        "null-password",
        "extra-field",
    ],
)
def test_credential_validation_is_bounded_and_never_echoes_inputs(
    client, password, case, caplog
):
    payload = credentials("synthetic_user", password)
    if case == "short-username":
        payload["username"] = "ab"
    elif case == "long-username":
        payload["username"] = "a" * 33
    elif case == "nonascii-username":
        payload["username"] = "naïve"
    elif case == "punctuation-username":
        payload["username"] = "not-an-email@example.test"
    elif case == "short-password":
        payload["password"] = "x" * 11
    elif case == "long-password":
        payload["password"] = "x" * 129
    elif case == "control-password":
        payload["password"] = "synthetic\ncontrol-value"
    elif case == "null-password":
        payload["password"] = None
    else:
        payload["unexpected"] = password.get_secret_value()
    response = client.post("/auth/register", json=payload)
    assert_error(response, 422)
    protected = [password.get_secret_value()]
    if isinstance(payload.get("password"), str):
        protected.append(payload["password"])
    safe = all(value not in response.text + caplog.text for value in protected)
    assert safe, "Validation must never expose a supplied secret."


def test_password_preserves_exact_leading_and_trailing_spaces(client):
    exact = SecretStr("  Synthetic exact password  ")
    register(client, exact)
    trimmed = SecretStr(exact.get_secret_value().strip())
    assert_error(
        client.post("/auth/login", json=credentials("synthetic_user", trimmed)), 401
    )
    token, _ = login(client, exact)
    assert client.get("/auth/me", headers=authorization(token)).status_code == 200


def test_login_me_logout_and_account_isolation(client, password, caplog, capsys):
    first = register(client, password)
    second = register(client, password, "another_user")
    first_token, _ = login(client, password)
    second_token, _ = login(client, password, "another_user")
    distinct = first_token.get_secret_value() != second_token.get_secret_value()
    assert distinct, "Independent sessions must use distinct opaque tokens."
    first_matches = (
        client.get("/auth/me", headers=authorization(first_token)).json() == first
    )
    second_matches = (
        client.get("/auth/me", headers=authorization(second_token)).json() == second
    )
    assert first_matches and second_matches, "Sessions must remain account-isolated."
    response = client.post("/auth/logout", headers=authorization(first_token))
    assert response.status_code == 204 and response.content == b""
    assert_error(client.get("/auth/me", headers=authorization(first_token)), 401)
    assert_error(client.post("/auth/logout", headers=authorization(first_token)), 401)
    unaffected = (
        client.get("/auth/me", headers=authorization(second_token)).json() == second
    )
    assert unaffected, "Revocation must not affect another account's session."
    captured = capsys.readouterr()
    logs = captured.out + captured.err + caplog.text
    safe = all(
        secret.get_secret_value() not in logs
        for secret in [password, first_token, second_token]
    )
    assert safe, "Credential material must never reach captured application output."


@pytest.mark.parametrize(
    "case", ["missing", "wrong-scheme", "short", "malformed", "unknown-valid-shape"]
)
def test_missing_and_invalid_bearer_tokens_fail_generically(client, case):
    values = {
        "wrong-scheme": "Basic synthetic",
        "short": "Bearer short",
        "malformed": "Bearer " + "!" * 43,
        "unknown-valid-shape": "Bearer " + "A" * 43,
    }
    headers = {} if case == "missing" else {"Authorization": values[case]}
    for route, method in [("/auth/me", "get"), ("/auth/logout", "post")]:
        response = getattr(client, method)(route, headers=headers)
        assert_error(response, 401)
        assert response.headers.get("www-authenticate", "").lower() == "bearer"


def test_session_expires_at_exact_thirty_minute_utc_boundary(client, password, clock):
    clock.value = clock.value.astimezone(timezone(timedelta(hours=3)))
    register(client, password)
    issued_at = clock.value
    token, expiration = login(client, password)
    expires = datetime.fromisoformat(expiration)
    assert expires.utcoffset() == timedelta(0)
    assert expires == issued_at + timedelta(minutes=30)
    clock.value = expires - timedelta(microseconds=1)
    assert client.get("/auth/me", headers=authorization(token)).status_code == 200
    clock.value = expires
    assert_error(client.get("/auth/me", headers=authorization(token)), 401)
    assert_error(client.post("/auth/logout", headers=authorization(token)), 401)


def test_users_sessions_and_revocation_persist_across_recreation(
    client, db_path, password, clock, monotonic_clock
):
    user = register(client, password)
    token, _ = login(client, password)
    with TestClient(
        create_app(db_path, clock=clock, monotonic_clock=monotonic_clock)
    ) as reopened:
        persisted = (
            reopened.get("/auth/me", headers=authorization(token)).json() == user
        )
        assert persisted, "Persisted sessions must identify the same public user."
        assert (
            reopened.post("/auth/logout", headers=authorization(token)).status_code
            == 204
        )
    with TestClient(
        create_app(db_path, clock=clock, monotonic_clock=monotonic_clock)
    ) as reopened:
        assert_error(reopened.get("/auth/me", headers=authorization(token)), 401)
        new_token, _ = login(reopened, password)
        persisted = (
            reopened.get("/auth/me", headers=authorization(new_token)).json() == user
        )
        assert persisted, "The account must survive session revocation."


def test_global_throttle_counts_unknown_wrong_and_successful_attempts(
    client, password, monotonic_clock
):
    register(client, password)
    wrong = SecretStr("Synthetic incorrect password")
    requests = [
        ("unknown_user", password, 401),
        ("synthetic_user", wrong, 401),
        ("synthetic_user", password, 200),
        ("unknown_user", password, 401),
        ("synthetic_user", password, 200),
    ]
    for username, supplied, status in requests:
        response = client.post("/auth/login", json=credentials(username, supplied))
        assert response.status_code == status
    denied = client.post("/auth/login", json=credentials("synthetic_user", password))
    assert_error(denied, 429)
    assert int(denied.headers["retry-after"]) == 60
    monotonic_clock.value += 59.9
    denied = client.post("/auth/login", json=credentials("synthetic_user", password))
    assert_error(denied, 429)
    assert int(denied.headers["retry-after"]) == 1
    monotonic_clock.value = 160.0
    assert (
        client.post(
            "/auth/login", json=credentials("synthetic_user", password)
        ).status_code
        == 200
    )


def test_invalid_login_body_does_not_consume_verification_budget(client, password):
    for _ in range(6):
        assert_error(client.post("/auth/login", json={"username": "ab"}), 422)
    for _ in range(5):
        assert_error(
            client.post("/auth/login", json=credentials("unknown_user", password)), 401
        )
    assert_error(
        client.post("/auth/login", json=credentials("unknown_user", password)), 429
    )


def test_concurrent_requests_reserve_only_five_slots(app, password, monkeypatch):
    barrier = threading.Barrier(6)
    original = app.state.service.limiter.reserve

    def synchronized_reservation():
        barrier.wait(timeout=10)
        return original()

    monkeypatch.setattr(app.state.service.limiter, "reserve", synchronized_reservation)

    def attempt(_):
        with TestClient(app) as independent:
            response = independent.post(
                "/auth/login", json=credentials("unknown_user", password)
            )
            return response.status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(attempt, range(6)))
    assert statuses.count(401) == 5 and statuses.count(429) == 1


def test_failed_registration_and_session_write_roll_back_without_returning_secrets(
    client, app, password, monkeypatch, caplog
):
    database = app.state.database
    original_connection = database.connection

    @contextmanager
    def fail_before_commit(*, write=False):
        with original_connection(write=write) as connection:
            yield connection
            if write:
                raise sqlite3.OperationalError("synthetic-private-driver-detail")

    monkeypatch.setattr(database, "connection", fail_before_commit)
    response = client.post(
        "/auth/register", json=credentials("synthetic_user", password)
    )
    assert_error(response, 503)
    monkeypatch.setattr(database, "connection", original_connection)
    with database.connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    register(client, password)
    monkeypatch.setattr(database, "connection", fail_before_commit)
    response = client.post("/auth/login", json=credentials("synthetic_user", password))
    assert_error(response, 503)
    safe_response = "token" not in response.json()
    assert safe_response
    monkeypatch.setattr(database, "connection", original_connection)
    with database.connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    safe = all(
        value not in response.text + caplog.text
        for value in [password.get_secret_value(), "synthetic-private-driver-detail"]
    )
    assert safe, "Failed transactions must not expose credentials or driver details."
