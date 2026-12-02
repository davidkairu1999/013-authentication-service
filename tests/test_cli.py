"""Explicit auth storage and loopback-only launcher configuration."""

import sys

import pytest

from auth_service import cli
from auth_service.database import Database


def test_auth_launcher_initializes_owned_database_and_uses_loopback(
    monkeypatch, tmp_path
):
    path = tmp_path / "synthetic-auth.sqlite3"
    monkeypatch.setattr(
        sys, "argv", ["auth-service", "init-db", "--database", str(path)]
    )
    assert cli.main() == 0
    with Database(path).connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    captured = {}
    monkeypatch.setattr(
        cli.uvicorn, "run", lambda app, **options: captured.update(options)
    )
    monkeypatch.setattr(sys, "argv", ["auth-service", "serve", "--database", str(path)])
    assert cli.main() == 0
    assert captured["host"] == "127.0.0.1" and captured["port"] == 8013
    assert captured["access_log"] is False


def test_auth_version_and_missing_database_error_are_safe(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(sys, "argv", ["auth-service", "--version"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 0
    assert capsys.readouterr().out.strip() == "auth-service 1.0.0"
    path = tmp_path / "synthetic-private-missing.sqlite3"
    monkeypatch.setattr(sys, "argv", ["auth-service", "serve", "--database", str(path)])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 2
    safe = str(path) not in capsys.readouterr().err
    assert safe and not path.exists()
