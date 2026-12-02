"""Isolated auth storage and masked synthetic credentials; never print secrets."""

from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from auth_service.app import create_app
from auth_service.database import initialize_database


@dataclass
class MutableClock:
    value: datetime = datetime(2026, 12, 2, 12, tzinfo=UTC)

    def __call__(self):
        return self.value


@dataclass
class MutableMonotonic:
    value: float = 100.0

    def __call__(self):
        return self.value


@pytest.fixture
def clock():
    return MutableClock()


@pytest.fixture
def monotonic_clock():
    return MutableMonotonic()


@pytest.fixture
def password():
    return SecretStr("Synthetic practice passphrase 013!")


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "synthetic-auth.sqlite3"
    initialize_database(path)
    return path


@pytest.fixture
def app(db_path, clock, monotonic_clock):
    return create_app(db_path, clock=clock, monotonic_clock=monotonic_clock)


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client
