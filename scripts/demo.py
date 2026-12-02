"""Exercise an installed service over owned loopback HTTP using synthetic data."""

import argparse
import json
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def demonstrate(python: Path, output: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    qa = root / ".qa"
    qa.mkdir(exist_ok=True)
    lines = [
        "PROJECT 013 — ACTUAL INSTALLED SYNTHETIC HTTP DEMONSTRATION",
        "Loopback only. Passwords, hashes and bearer tokens are withheld.",
        "UTC timestamps are actual observations, not benchmarks.",
        "",
    ]
    password = secrets.token_urlsafe(24)
    wrong_password = secrets.token_urlsafe(24)
    secrets_to_withhold = [password, wrong_password]

    def sanitized(value):
        if isinstance(value, dict):
            return {
                key: "<withheld>"
                if key in {"password", "token", "password_hash", "token_hash"}
                else sanitized(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [sanitized(item) for item in value]
        return value

    with tempfile.TemporaryDirectory(prefix="smoke-", dir=qa) as temporary:
        database = Path(temporary) / "auth.sqlite3"
        subprocess.run(
            [
                str(python),
                "-I",
                "-m",
                "auth_service",
                "init-db",
                "--database",
                str(database),
            ],
            cwd=root.parent,
            check=True,
            capture_output=True,
        )
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        process = subprocess.Popen(
            [
                str(python),
                "-I",
                "-m",
                "auth_service",
                "serve",
                "--database",
                str(database),
                "--port",
                str(port),
            ],
            cwd=root.parent,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        base = f"http://127.0.0.1:{port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def request(method, path, expected, payload=None, record=True, bearer=None):
            data = json.dumps(payload).encode() if payload is not None else None
            req = urllib.request.Request(
                base + path,
                data=data,
                method=method,
                headers={
                    "Content-Type": "application/json",
                    **({"Authorization": "Bearer " + bearer} if bearer else {}),
                },
            )
            try:
                response = opener.open(req, timeout=2)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                status, body = response.status, response.read(65536)
            assert status == expected, (method, path, status)
            result = json.loads(body) if body else None
            if record:
                lines.extend(
                    [
                        f"{method} {path}"
                        + (
                            " " + json.dumps(sanitized(payload))
                            if payload is not None
                            else ""
                        ),
                        f"HTTP {status}",
                        json.dumps(
                            sanitized(result), ensure_ascii=False, sort_keys=True
                        )
                        if result is not None
                        else "(empty body)",
                        "",
                    ]
                )
            return result

        try:
            deadline = time.monotonic() + 10
            while True:
                if process.poll() is not None:
                    raise RuntimeError("Synthetic server exited before readiness.")
                try:
                    request("GET", "/health", 200, record=False)
                    break
                except (urllib.error.URLError, TimeoutError):
                    if time.monotonic() >= deadline:
                        raise RuntimeError(
                            "Synthetic server did not become ready."
                        ) from None
                    time.sleep(0.03)
            assert request("GET", "/health", 200) == {"status": "ok"}
            public_user = request(
                "POST",
                "/auth/register",
                201,
                {"username": "demo_reader", "password": password},
            )
            if set(public_user) != {"id", "username", "created_at"}:
                raise RuntimeError("Unexpected public user fields.")
            request(
                "POST",
                "/auth/register",
                409,
                {"username": "DEMO_READER", "password": password},
            )
            request(
                "POST",
                "/auth/login",
                401,
                {"username": "demo_reader", "password": wrong_password},
            )
            request(
                "POST",
                "/auth/login",
                401,
                {"username": "demo_missing", "password": wrong_password},
            )
            session = request(
                "POST",
                "/auth/login",
                200,
                {"username": "demo_reader", "password": password},
            )
            if set(session) != {"token", "token_type", "expires_at"}:
                raise RuntimeError("Unexpected session fields.")
            token = session["token"]
            secrets_to_withhold.append(token)
            me = request("GET", "/auth/me", 200, bearer=token)
            if me != public_user:
                raise RuntimeError("Authenticated public user did not match.")
            request("GET", "/auth/me", 401)
            request("POST", "/auth/logout", 204, bearer=token)
            request("GET", "/auth/me", 401, bearer=token)
            second = request(
                "POST",
                "/auth/login",
                200,
                {"username": "demo_reader", "password": password},
            )
            secrets_to_withhold.append(second["token"])
            if second["token"] == token:
                raise RuntimeError("Session token unexpectedly reused.")
            request(
                "POST",
                "/auth/login",
                401,
                {"username": "demo_missing", "password": wrong_password},
            )
            request(
                "POST",
                "/auth/login",
                429,
                {"username": "demo_reader", "password": password},
            )
            request("GET", "/openapi.json", 200, record=False)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            if process.stderr:
                process.stderr.close()
    output.parent.mkdir(exist_ok=True)
    transcript = "\n".join(lines)
    if any(secret in transcript for secret in secrets_to_withhold):
        raise RuntimeError("Secret sanitization check failed; transcript withheld.")
    output.write_text(transcript, encoding="utf-8")
    print(
        "PASS: installed loopback registration, authentication, "
        "revocation, global throttling and sanitized output"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    parser.add_argument("--output", type=Path, default=Path(".qa/demo.txt"))
    args = parser.parse_args()
    demonstrate(args.python.absolute(), args.output.absolute())
