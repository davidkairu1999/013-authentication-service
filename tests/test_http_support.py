"""ASGI bodies and safe errors, without opening any external network sockets."""

import asyncio
import json
import sqlite3

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict

from auth_service.database import DatabaseError
from auth_service.http_support import (
    MAX_REQUEST_BYTES,
    BodyLimitMiddleware,
    install_handlers,
)


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: int


@pytest.fixture
def error_client():
    app = FastAPI()
    install_handlers(app)

    @app.post("/validated", response_model=Input)
    def validated(data: Input):
        return data

    @app.get("/invalid-response", response_model=Input)
    def invalid_response():
        return {"value": "synthetic-private-value"}

    @app.get("/sqlite-error")
    def sqlite_error():
        raise sqlite3.OperationalError("synthetic-private-file")

    @app.get("/db-error")
    def db_error():
        raise DatabaseError("synthetic-private-file")

    @app.get("/unexpected-error")
    def unexpected_error():
        raise RuntimeError("synthetic-private-value")

    @app.get("/value-error")
    def value_error():
        raise ValueError("synthetic-private-value")

    @app.get("/http-error/{status}")
    def http_error(status: int):
        raise HTTPException(status, "Constant public detail.")

    with TestClient(app, raise_server_exceptions=False) as client:
        yield client


def test_invalid_input_and_response_errors_never_echo_values(error_client):
    response = error_client.post(
        "/validated", json={"value": "synthetic-private-value"}
    )
    assert response.status_code == 422
    assert response.json() == {
        "error": {"code": "invalid_request", "message": "Request validation failed."}
    }
    assert "synthetic-private" not in response.text
    response = error_client.get("/invalid-response")
    assert response.status_code == 500
    assert response.json() == {
        "error": {"code": "internal_error", "message": "Response validation failed."}
    }
    assert "synthetic-private" not in response.text


@pytest.mark.parametrize("path", ["/sqlite-error", "/db-error"])
def test_database_errors_are_generic_service_unavailable(error_client, path):
    response = error_client.get(path)
    assert response.status_code == 503
    assert response.json() == {
        "error": {
            "code": "database_unavailable",
            "message": "Database operation unavailable.",
        }
    }
    assert "synthetic-private" not in response.text


def test_http_error_codes_constant_details_and_method_header(error_client):
    response = error_client.get("/http-error/409")
    assert response.json() == {
        "error": {"code": "conflict", "message": "Constant public detail."}
    }
    response = error_client.get("/http-error/500")
    assert response.json() == {
        "error": {"code": "internal_error", "message": "Internal Server Error"}
    }
    response = error_client.get("/validated")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"
    assert response.headers["allow"] == "POST"
    assert error_client.get("/missing").json()["error"]["code"] == "not_found"


def run_body(chunks, *, headers=None, disconnect=False, scope_type="http"):
    observed = []
    responses = []
    messages = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]
    if disconnect:
        messages = [{"type": "http.disconnect"}]
    iterator = iter(messages)

    async def receive():
        return next(iterator)

    async def send(message):
        responses.append(message)

    async def app(scope, receive, send):
        observed.append(scope["type"])
        if scope["type"] == "http":
            observed.append(await receive())

    scope = {"type": scope_type, "headers": headers or []}
    asyncio.run(BodyLimitMiddleware(app)(scope, receive, send))
    return observed, responses


def response_json(messages):
    return json.loads(
        next(
            message["body"]
            for message in messages
            if message["type"] == "http.response.body"
        )
    )


def test_exact_body_limit_is_allowed_and_chunks_are_reassembled():
    observed, responses = run_body([b"a" * 8192, b"b" * 8192])
    assert responses == []
    assert observed[0] == "http"
    assert observed[1] == {
        "type": "http.request",
        "body": b"a" * 8192 + b"b" * 8192,
        "more_body": False,
    }


@pytest.mark.parametrize("headers", [[], [(b"content-length", b"1")]])
def test_oversized_chunked_body_is_refused_before_route_dispatch(headers):
    observed, responses = run_body([b"x" * MAX_REQUEST_BYTES, b"y"], headers=headers)
    assert observed == []
    assert responses[0]["status"] == 413
    assert response_json(responses)["error"]["code"] == "payload_too_large"


def test_declared_oversize_never_reads_body():
    observed, responses = run_body([], headers=[(b"content-length", b"16385")])
    assert observed == []
    assert responses[0]["status"] == 413


@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"not-a-number")],
        [(b"content-length", b"-1")],
        [(b"content-length", b"1"), (b"content-length", b"1")],
    ],
)
def test_invalid_length_headers_are_safe_400(headers):
    observed, responses = run_body([], headers=headers)
    assert observed == []
    assert responses[0]["status"] == 400
    assert response_json(responses)["error"]["code"] == "invalid_request"


def test_very_long_length_header_is_bounded():
    observed, responses = run_body([], headers=[(b"content-length", b"9" * 5000)])
    assert observed == []
    assert responses[0]["status"] == 413


def test_disconnect_does_not_dispatch_and_non_http_passes_through():
    observed, responses = run_body([], disconnect=True)
    assert observed == responses == []
    observed, responses = run_body([], scope_type="lifespan")
    assert observed == ["lifespan"]
    assert responses == []


@pytest.mark.parametrize("path", ["/unexpected-error", "/value-error"])
def test_unexpected_errors_are_generic_json_without_raw_logging(
    error_client, path, caplog
):
    response = error_client.get(path)
    assert response.status_code == 500
    assert response.json() == {
        "error": {"code": "internal_error", "message": "Internal server error."}
    }
    assert "synthetic-private" not in response.text
    assert "synthetic-private" not in caplog.text
