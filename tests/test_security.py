"""Real cryptography and persistence evidence without exposing secret values."""

import hashlib
import re

from argon2 import extract_parameters
from argon2.low_level import Type
from pydantic import SecretStr


def payload(username, password):
    return {"username": username, "password": password.get_secret_value()}


def test_real_argon2id_profile_unique_salts_and_no_plaintext_storage(
    client, app, db_path, password
):
    for username in ("synthetic_alpha", "synthetic_beta"):
        response = client.post("/auth/register", json=payload(username, password))
        assert response.status_code == 201
    with app.state.database.connection() as connection:
        hashes = [
            SecretStr(row[0])
            for row in connection.execute("SELECT password_hash FROM users ORDER BY id")
        ]
    assert len(hashes) == 2
    distinct = hashes[0].get_secret_value() != hashes[1].get_secret_value()
    assert distinct, "Independent password hashes must use fresh salts."
    for encoded in hashes:
        parameters = extract_parameters(encoded.get_secret_value())
        assert parameters.type == Type.ID
        assert parameters.memory_cost == 65536
        assert parameters.time_cost == 3 and parameters.parallelism == 4
        assert parameters.salt_len == 16 and parameters.hash_len == 32
        verified = app.state.service.hasher.verify(
            encoded.get_secret_value(), password.get_secret_value()
        )
        assert verified, "Real production Argon2id verification must succeed."
    absent = password.get_secret_value().encode() not in db_path.read_bytes()
    assert absent, "SQLite pages must not contain plaintext passwords."


def test_unknown_and_wrong_password_each_do_one_equivalent_profile_verification(
    client, app, password, monkeypatch
):
    assert (
        client.post("/auth/register", json=payload("known_user", password)).status_code
        == 201
    )
    actual = app.state.service.hasher
    observed_profiles = []

    class RecordingHasher:
        def verify(self, encoded, candidate):
            parameters = extract_parameters(encoded)
            observed_profiles.append(
                (
                    parameters.type,
                    parameters.memory_cost,
                    parameters.time_cost,
                    parameters.parallelism,
                    parameters.hash_len,
                    parameters.salt_len,
                )
            )
            return actual.verify(encoded, candidate)

        def __getattr__(self, name):
            return getattr(actual, name)

    monkeypatch.setattr(app.state.service, "hasher", RecordingHasher())
    wrong = SecretStr("Synthetic wrong credential value")
    known = client.post("/auth/login", json=payload("known_user", wrong))
    unknown = client.post("/auth/login", json=payload("unknown_user", wrong))
    assert known.status_code == unknown.status_code == 401
    same_error = known.json() == unknown.json()
    assert same_error, "Unknown and wrong-password responses must be indistinguishable."
    safe = wrong.get_secret_value() not in known.text + unknown.text
    assert safe, "Invalid-login responses must never echo the supplied password."
    assert len(observed_profiles) == 2
    assert observed_profiles[0] == observed_profiles[1]
    assert observed_profiles[0] == (Type.ID, 65536, 3, 4, 32, 16)


def test_token_is_opaque_and_only_digest_is_persisted(
    client, app, db_path, password, monkeypatch
):
    assert (
        client.post(
            "/auth/register", json=payload("synthetic_user", password)
        ).status_code
        == 201
    )
    from auth_service import service

    original_generator = service.secrets.token_urlsafe
    entropy_requests = []

    def observed_generator(nbytes):
        entropy_requests.append(nbytes)
        return original_generator(nbytes)

    monkeypatch.setattr(service.secrets, "token_urlsafe", observed_generator)
    response = client.post("/auth/login", json=payload("synthetic_user", password))
    assert response.status_code == 200
    assert entropy_requests == [32]
    assert response.headers["cache-control"] == "no-store"
    token = SecretStr(response.json()["token"])
    valid_shape = (
        re.fullmatch(r"[A-Za-z0-9_-]{43}", token.get_secret_value()) is not None
    )
    assert valid_shape, "A 32-byte opaque token must have its expected URL-safe shape."
    expected = SecretStr(hashlib.sha256(token.get_secret_value().encode()).hexdigest())
    with app.state.database.connection() as connection:
        row = connection.execute(
            "SELECT token_digest,revoked_at FROM sessions"
        ).fetchone()
        stored = SecretStr(row["token_digest"])
        assert row["revoked_at"] is None
        columns = {row[1] for row in connection.execute("PRAGMA table_info(sessions)")}
        assert "token_digest" in columns and "token" not in columns
    correct_digest = stored.get_secret_value() == expected.get_secret_value()
    assert correct_digest, "Only the token digest may be persisted."
    absent = token.get_secret_value().encode() not in db_path.read_bytes()
    assert absent, "SQLite pages must not contain a live bearer token."
