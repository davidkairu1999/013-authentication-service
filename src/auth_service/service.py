"""Argon2id password verification and revocable opaque local sessions."""

import base64
import hashlib
import math
import re
import secrets
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.profiles import RFC_9106_LOW_MEMORY

from auth_service.database import Database
from auth_service.models import Credentials

SESSION_LIFETIME = timedelta(minutes=30)
LOGIN_LIMIT = 5
LOGIN_WINDOW_SECONDS = 60
_PUBLIC_USER_COLUMNS = "id, username, created_at"


def utcnow() -> datetime:
    return datetime.now(UTC)


class AuthError(Exception):
    """A constant public outcome; no credential or storage details are attached."""

    def __init__(self, status_code: int, message: str, *, headers=None):
        self.status_code = status_code
        self.message = message
        self.headers = headers
        super().__init__(message)


def unauthorized(message="Authentication required or session invalid.") -> AuthError:
    return AuthError(401, message, headers={"WWW-Authenticate": "Bearer"})


class LoginThrottle:
    """One bounded, thread-safe fixed window for the entire application instance."""

    def __init__(self, monotonic_clock: Callable[[], float] = time.monotonic):
        self.monotonic_clock = monotonic_clock
        self._lock = threading.Lock()
        self._started = None
        self._attempts = 0

    def reserve(self) -> None:
        with self._lock:
            now = self.monotonic_clock()
            if (
                isinstance(now, bool)
                or not isinstance(now, (int, float))
                or not math.isfinite(now)
            ):
                raise ValueError(
                    "Configured monotonic clock must return a finite number."
                )
            if self._started is not None and now < self._started:
                raise ValueError("Configured monotonic clock moved backwards.")
            if self._started is None or now >= self._started + LOGIN_WINDOW_SECONDS:
                self._started = now
                self._attempts = 0
            if self._attempts >= LOGIN_LIMIT:
                remaining = max(
                    1, math.ceil(self._started + LOGIN_WINDOW_SECONDS - now)
                )
                raise AuthError(
                    429,
                    "Too many login attempts. Retry later.",
                    headers={"Retry-After": str(remaining)},
                )
            self._attempts += 1


def token_digest(token: str | None) -> str:
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise unauthorized()
    decoded = base64.urlsafe_b64decode(token + "=")
    if (
        len(decoded) != 32
        or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != token
    ):
        raise unauthorized()
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class AuthService:
    def __init__(
        self,
        database: Database,
        clock: Callable[[], datetime] = utcnow,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ):
        self.database = database
        self.clock = clock
        self.hasher = PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)
        # A fresh real hash makes unknown accounts take the same one-verify path.
        self.dummy_hash = self.hasher.hash(secrets.token_urlsafe(32))
        self.limiter = LoginThrottle(monotonic_clock)

    def _now(self) -> datetime:
        value = self.clock()
        if (
            not isinstance(value, datetime)
            or value.tzinfo is None
            or value.utcoffset() is None
        ):
            raise ValueError("Configured clock must return a timezone-aware datetime.")
        return value.astimezone(UTC)

    def register(self, data: Credentials) -> dict:
        # Argon2 work deliberately occurs before opening the SQLite writer lock.
        password_hash = self.hasher.hash(data.password.get_secret_value())
        created_at = self._now().isoformat()
        with self.database.connection(write=True) as connection:
            if connection.execute(
                "SELECT 1 FROM users WHERE username = ?", (data.username,)
            ).fetchone():
                raise AuthError(409, "Username already exists.")
            cursor = connection.execute(
                "INSERT INTO users(username, password_hash, created_at) "
                "VALUES (?, ?, ?)",
                (data.username, password_hash, created_at),
            )
            return dict(
                connection.execute(
                    "SELECT " + _PUBLIC_USER_COLUMNS + " FROM users WHERE id = ?",
                    (cursor.lastrowid,),
                ).fetchone()
            )

    def login(self, data: Credentials) -> dict:
        self.limiter.reserve()  # Counts valid attempts before any expensive work.
        with self.database.connection() as connection:
            user = connection.execute(
                "SELECT id, password_hash FROM users WHERE username = ?",
                (data.username,),
            ).fetchone()
        encoded_hash = user["password_hash"] if user is not None else self.dummy_hash
        try:
            verified = self.hasher.verify(
                encoded_hash, data.password.get_secret_value()
            )
        except (VerificationError, InvalidHashError):
            raise unauthorized("Invalid username or password.") from None
        if user is None or not verified:
            raise unauthorized("Invalid username or password.")
        # Plaintext tokens are returned once. Only their SHA-256 digests reach SQLite.
        token = secrets.token_urlsafe(32)
        digest = token_digest(token)
        created = self._now()
        expires = created + SESSION_LIFETIME
        with self.database.connection(write=True) as connection:
            connection.execute(
                "INSERT INTO sessions(token_digest, user_id, created_at, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (digest, user["id"], created.isoformat(), expires.isoformat()),
            )
        return {"token": token, "token_type": "bearer", "expires_at": expires}

    def _active_session(self, connection, digest: str, now: datetime):
        row = connection.execute(
            "SELECT * FROM sessions WHERE token_digest = ?", (digest,)
        ).fetchone()
        if row is None or row["revoked_at"] is not None:
            raise unauthorized()
        expires = datetime.fromisoformat(row["expires_at"])
        if expires.tzinfo is None:
            raise ValueError("Stored session expiry must be timezone-aware.")
        if now >= expires:
            raise unauthorized()
        return row

    def me(self, token: str | None) -> dict:
        digest = token_digest(token)
        now = self._now()
        with self.database.connection() as connection:
            session = self._active_session(connection, digest, now)
            user = connection.execute(
                "SELECT " + _PUBLIC_USER_COLUMNS + " FROM users WHERE id = ?",
                (session["user_id"],),
            ).fetchone()
            if user is None:
                raise unauthorized()
            return dict(user)

    def logout(self, token: str | None) -> None:
        digest = token_digest(token)
        now = self._now()
        with self.database.connection(write=True) as connection:
            session = self._active_session(connection, digest, now)
            created = datetime.fromisoformat(session["created_at"])
            if created.tzinfo is None or now < created:
                raise ValueError("Configured clock precedes the session creation time.")
            connection.execute(
                "UPDATE sessions SET revoked_at = ? WHERE token_digest = ?",
                (now.isoformat(), digest),
            )
