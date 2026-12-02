"""Owned SQLite storage with explicit initialization and scoped transactions.

The containing directory must stay under the operator's control. Path checks
prevent accidental unsafe access; they are not protection from hostile races.
"""

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

APPLICATION_ID = 0x5031300D
SCHEMA_VERSION = 1
BUSY_TIMEOUT_MS = 5000

_SCHEMA = {
    "users": """CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE CHECK(
            length(username) BETWEEN 3 AND 32
            AND username NOT GLOB '*[^a-z0-9_]*'),
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""",
    "sessions": """CREATE TABLE sessions (
        token_digest TEXT PRIMARY KEY NOT NULL CHECK(
            length(token_digest) = 64 AND token_digest NOT GLOB '*[^0-9a-f]*'),
        user_id INTEGER NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL CHECK(expires_at > created_at),
        revoked_at TEXT CHECK(revoked_at IS NULL OR revoked_at >= created_at)
    )""",
    "sessions_user": "CREATE INDEX sessions_user ON sessions(user_id)",
}


class DatabaseError(ValueError):
    """An actionable storage error that does not disclose a filesystem path."""


def _path(value: str | Path) -> Path:
    path = Path(value)
    if ".." in path.parts:
        raise DatabaseError("Database paths must not contain parent traversal.")
    path = path.absolute()
    current = Path(path.anchor)
    try:
        for part in path.parts[1:-1]:
            current /= part
            info = current.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise DatabaseError(
                    "Database parents must be existing nonsymlink directories."
                )
    except OSError:
        raise DatabaseError(
            "Unable to inspect the database directory safely."
        ) from None
    return path


def _validate_regular(info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise DatabaseError("Database must be a regular file with exactly one link.")
    if os.name == "posix":
        if info.st_uid != os.getuid():
            raise DatabaseError("Database must be owned by the current user.")
        if info.st_mode & 0o077:
            raise DatabaseError("Database permissions must allow only owner access.")


def _regular(path: Path) -> os.stat_result:
    try:
        info = path.lstat()
    except OSError:
        raise DatabaseError(
            "Database file is unavailable; initialize it explicitly."
        ) from None
    _validate_regular(info)
    return info


def _sidecars(path: Path, *, initializing: bool = False) -> None:
    # Journals may legitimately disappear as another request commits.
    # One lstat snapshot avoids an exists()/lstat() race during that cleanup.
    for suffix in ("-journal", "-wal", "-shm"):
        companion = path.with_name(path.name + suffix)
        try:
            info = companion.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise DatabaseError("Unable to inspect database companion files.") from None
        if initializing:
            raise DatabaseError("Database companion paths already exist.")
        _validate_regular(info)


def _open(path: Path, mode: str) -> sqlite3.Connection:
    connection = sqlite3.connect(
        path.as_uri() + f"?mode={mode}",
        uri=True,
        timeout=BUSY_TIMEOUT_MS / 1000,
        isolation_level=None,
        autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL,
    )
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    except BaseException:
        connection.close()
        raise
    return connection


def _verify_schema(connection: sqlite3.Connection) -> None:
    if (
        connection.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
        or connection.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION
    ):
        raise DatabaseError(
            "Database is unrelated or its schema version is unsupported."
        )
    objects = dict(
        connection.execute(
            "SELECT name, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'"
        )
    )
    if objects != _SCHEMA:
        raise DatabaseError(
            "Database schema does not match the authentication service format."
        )


def initialize_database(value: str | Path) -> None:
    """Exclusively create one owned database; never overwrite an existing file."""
    path = _path(value)
    _sidecars(path, initializing=True)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise DatabaseError(
            "Database initialization requires a new writable file path."
        ) from None
    identity = os.fstat(descriptor)
    os.close(descriptor)
    connection = None
    try:
        connection = _open(path, "rw")
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        for statement in _SCHEMA.values():
            connection.execute(statement)
        connection.commit()
    except BaseException as error:
        if connection is not None:
            with suppress(sqlite3.Error):
                connection.rollback()
            connection.close()
            connection = None
        # Remove only the file exclusively created by this failed initialization.
        try:
            current = path.lstat()
            if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                path.unlink()
        except FileNotFoundError:
            pass
        if isinstance(error, (sqlite3.Error, OSError)):
            raise DatabaseError(
                "Unable to initialize the authentication database safely."
            ) from None
        raise
    finally:
        if connection is not None:
            connection.close()


class Database:
    def __init__(self, value: str | Path):
        self.path = _path(value)
        before = _regular(self.path)
        _sidecars(self.path)
        connection = None
        try:
            connection = _open(self.path, "ro")
            _verify_schema(connection)
        except sqlite3.Error:
            raise DatabaseError(
                "Unable to verify an owned authentication database."
            ) from None
        finally:
            if connection is not None:
                connection.close()
        after = _regular(self.path)
        self.identity = (before.st_dev, before.st_ino)
        if (after.st_dev, after.st_ino) != self.identity:
            raise DatabaseError("Database file changed during verification.")

    @contextmanager
    def connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        _path(self.path)
        info = _regular(self.path)
        if (info.st_dev, info.st_ino) != self.identity:
            raise DatabaseError(
                "Database file changed; restart with verified configuration."
            )
        _sidecars(self.path)
        connection = _open(self.path, "rw")
        try:
            if not write:
                connection.execute("PRAGMA query_only = ON")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()
