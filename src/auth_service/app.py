"""Explicit local authentication application with OpenAPI bearer security."""

import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Request, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from auth_service.database import Database
from auth_service.http_support import error_response, install_handlers
from auth_service.models import (
    Credentials,
    ErrorResponse,
    Health,
    LoginResponse,
    PublicUser,
)
from auth_service.service import AuthError, AuthService, utcnow


class BoundedBearer(HTTPBearer):
    async def __call__(self, request: Request) -> HTTPAuthorizationCredentials | None:
        headers = request.headers.getlist("authorization")
        if len(headers) != 1 or len(headers[0]) > 64 or not headers[0].isprintable():
            return None
        return await super().__call__(request)


bearer = BoundedBearer(
    auto_error=False,
    scheme_name="OpaqueSession",
    description="Opaque local session token issued by POST /auth/login.",
)
BearerCredentials = Annotated[HTTPAuthorizationCredentials | None, Security(bearer)]


def create_app(
    database_path: Path,
    *,
    clock: Callable[[], datetime] = utcnow,
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> FastAPI:
    database = Database(database_path)
    service = AuthService(database, clock, monotonic_clock)
    app = FastAPI(
        title="Project 013 — Authentication Service",
        version="1.0.0",
        responses={
            code: {"model": ErrorResponse}
            for code in (401, 409, 413, 422, 429, 500, 503)
        },
    )
    app.state.database = database
    app.state.service = service
    install_handlers(app)

    @app.exception_handler(AuthError)
    async def auth_error(request, error):
        codes = {401: "unauthorized", 409: "conflict", 429: "rate_limited"}
        return error_response(
            error.status_code,
            codes.get(error.status_code, "internal_error"),
            error.message,
            error.headers,
        )

    @app.get("/health", response_model=Health)
    def health():
        with database.connection() as connection:
            connection.execute("SELECT 1").fetchone()
        return {"status": "ok"}

    @app.post("/auth/register", response_model=PublicUser, status_code=201)
    def register(data: Credentials):
        return service.register(data)

    @app.post("/auth/login", response_model=LoginResponse)
    def login(data: Credentials, response: Response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return service.login(data)

    @app.get("/auth/me", response_model=PublicUser)
    def me(credentials: BearerCredentials):
        return service.me(credentials.credentials if credentials is not None else None)

    @app.post("/auth/logout", status_code=204)
    def logout(credentials: BearerCredentials):
        service.logout(credentials.credentials if credentials is not None else None)
        return Response(status_code=204)

    return app
