"""Auth schema ownership, session relationships and reliable connection scopes."""

import os
import sqlite3

import pytest

from auth_service.database import (
    APPLICATION_ID,
    SCHEMA_VERSION,
    Database,
    DatabaseError,
    initialize_database,
)

CREATED = "2026-12-02T12:00:00+00:00"
EXPIRES = "2026-12-02T12:30:00+00:00"


def test_owned_auth_schema_and_every_connection_enforces_foreign_keys(db_path):
    database = Database(db_path)
    assert db_path.stat().st_mode & 0o777 == 0o600
    for write in (False, True):
        with database.connection(write=write) as connection:
            assert (
                connection.execute("PRAGMA application_id").fetchone()[0]
                == APPLICATION_ID
            )
            assert (
                connection.execute("PRAGMA user_version").fetchone()[0]
                == SCHEMA_VERSION
            )
            assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            assert connection.in_transaction
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_schema WHERE type='table' "
                    "AND name NOT GLOB 'sqlite_*'"
                )
            }
            assert tables == {"users", "sessions"}
        with pytest.raises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")


def test_session_foreign_key_and_unique_digest_enforced(db_path, client, password):
    database = Database(db_path)
    with pytest.raises(sqlite3.IntegrityError):
        with database.connection(write=True) as connection:
            connection.execute(
                "INSERT INTO sessions(token_digest,user_id,created_at,"
                "expires_at,revoked_at) VALUES(?,?,?,?,NULL)",
                ("a" * 64, 999999, CREATED, EXPIRES),
            )
    with database.connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    response = client.post(
        "/auth/register",
        json={"username": "synthetic_user", "password": password.get_secret_value()},
    )
    assert response.status_code == 201
    user_id = response.json()["id"]
    statement = (
        "INSERT INTO sessions(token_digest,user_id,created_at,expires_at,revoked_at) "
        "VALUES(?,?,?,?,NULL)"
    )
    with database.connection(write=True) as connection:
        connection.execute(statement, ("b" * 64, user_id, CREATED, EXPIRES))
    with pytest.raises(sqlite3.IntegrityError):
        with database.connection(write=True) as connection:
            connection.execute(statement, ("b" * 64, user_id, CREATED, EXPIRES))
    with database.connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1


def test_unrelated_and_foreign_application_databases_are_never_adopted(
    tmp_path, db_path
):
    unrelated = tmp_path / "unrelated.sqlite3"
    with sqlite3.connect(unrelated) as connection:
        connection.execute("CREATE TABLE unrelated(value TEXT)")
    unrelated.chmod(0o600)
    before = unrelated.read_bytes()
    with pytest.raises(DatabaseError):
        initialize_database(unrelated)
    with pytest.raises(DatabaseError):
        Database(unrelated)
    unchanged = unrelated.read_bytes() == before
    assert unchanged
    with sqlite3.connect(db_path) as connection:
        connection.execute(f"PRAGMA application_id={APPLICATION_ID + 1}")
    with pytest.raises(DatabaseError):
        Database(db_path)


def test_unsafe_auth_database_links_permissions_and_replacement_are_refused(
    tmp_path, db_path
):
    database = Database(db_path)
    link = tmp_path / "link.sqlite3"
    link.symlink_to(db_path)
    with pytest.raises(DatabaseError):
        Database(link)
    hard = tmp_path / "hard.sqlite3"
    os.link(db_path, hard)
    with pytest.raises(DatabaseError):
        Database(db_path)
    hard.unlink()
    db_path.chmod(0o644)
    with pytest.raises(DatabaseError):
        Database(db_path)
    db_path.chmod(0o600)
    db_path.rename(db_path.with_suffix(".preserved"))
    initialize_database(db_path)
    with pytest.raises(DatabaseError):
        with database.connection():
            pass


def test_auth_schema_rejects_unrecognized_tables_and_read_scope_is_query_only(db_path):
    database = Database(db_path)
    with database.connection() as connection:
        with pytest.raises(sqlite3.OperationalError):
            connection.execute("CREATE TABLE forbidden(value TEXT)")
    with sqlite3.connect(db_path) as connection:
        connection.execute("CREATE TABLE unrecognized(value TEXT)")
    with pytest.raises(DatabaseError, match="schema"):
        Database(db_path)
