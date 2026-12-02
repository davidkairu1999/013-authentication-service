"""Small safe error contract and bounded ASGI request buffering."""

import sqlite3
from http import HTTPStatus

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError, ResponseValidationError
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from auth_service.database import DatabaseError

MAX_REQUEST_BYTES = 16 * 1024


def error_response(status: int, code: str, message: str, headers=None) -> JSONResponse:
    return JSONResponse(
        {"error": {"code": code, "message": message}},
        status_code=status,
        headers=headers,
    )


class BodyLimitMiddleware:
    """Count actual received bytes, including bodies without Content-Length."""

    def __init__(self, app: ASGIApp, limit: int = MAX_REQUEST_BYTES):
        self.app = app
        self.limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        lengths = [
            value for key, value in scope["headers"] if key.lower() == b"content-length"
        ]
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit():
                response = error_response(
                    400, "invalid_request", "Invalid request headers."
                )
                await response(scope, receive, send)
                return
            # Bound digit parsing too; arbitrarily long integers are invalid.
            if len(lengths[0]) > 10 or int(lengths[0]) > self.limit:
                response = error_response(
                    413, "payload_too_large", "Request body exceeds 16 KiB."
                )
                await response(scope, receive, send)
                return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.limit:
                response = error_response(
                    413, "payload_too_large", "Request body exceeds 16 KiB."
                )
                await response(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        delivered = False

        async def bounded_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        started = False
        finished = False

        async def checked_send(message):
            nonlocal started, finished
            if message["type"] == "http.response.start":
                started = True
            if message["type"] == "http.response.body" and not message.get(
                "more_body", False
            ):
                finished = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, checked_send)
        except Exception:
            # Catch before Starlette's outer server-error logger can echo a traceback.
            if not started:
                response = error_response(
                    500, "internal_error", "Internal server error."
                )
                await response(scope, receive, send)
            elif not finished:
                # HTTP status cannot be changed once headers have been sent.
                await send(
                    {"type": "http.response.body", "body": b"", "more_body": False}
                )


def install_handlers(app: FastAPI) -> None:
    app.add_middleware(BodyLimitMiddleware)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, error):
        return error_response(422, "invalid_request", "Request validation failed.")

    @app.exception_handler(Exception)
    @app.exception_handler(ValueError)
    async def unexpected_error(request, error):
        return error_response(500, "internal_error", "Internal server error.")

    @app.exception_handler(ResponseValidationError)
    async def invalid_response(request, error):
        return error_response(500, "internal_error", "Response validation failed.")

    @app.exception_handler(HTTPException)
    async def http_error(request, error):
        codes = {
            400: "bad_request",
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            409: "conflict",
            413: "payload_too_large",
            422: "invalid_request",
            429: "rate_limited",
            500: "internal_error",
            503: "service_unavailable",
        }
        try:
            message = HTTPStatus(error.status_code).phrase
        except ValueError:
            message = "HTTP request failed."
        # Routes must use constant public details, never values supplied by a request.
        if (
            error.status_code < 500
            and isinstance(error.detail, str)
            and 1 <= len(error.detail) <= 200
            and error.detail.isprintable()
        ):
            message = error.detail
        return error_response(
            error.status_code,
            codes.get(error.status_code, "http_error"),
            message,
            error.headers,
        )

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(DatabaseError)
    async def database_error(request, error):
        return error_response(
            503, "database_unavailable", "Database operation unavailable."
        )
