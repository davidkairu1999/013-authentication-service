"""Public API contracts; credentials are secret-bearing inputs, never user records."""

import re
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StrictInt,
    field_validator,
)


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credentials(APIModel):
    username: Annotated[str, Field(min_length=3, max_length=32)]
    password: Annotated[SecretStr, Field(min_length=12, max_length=128)]

    @field_validator("username", mode="before")
    @classmethod
    def normalize_username(cls, value):
        if not isinstance(value, str) or not value.isascii() or not value.isprintable():
            raise ValueError("Invalid username.")
        value = value.strip().lower()
        if not re.fullmatch(r"[a-z0-9_]{3,32}", value):
            raise ValueError("Invalid username.")
        return value

    @field_validator("password", mode="before")
    @classmethod
    def validate_password(cls, value):
        value = value.get_secret_value() if isinstance(value, SecretStr) else value
        if (
            not isinstance(value, str)
            or not 12 <= len(value) <= 128
            or not value.isprintable()
        ):
            raise ValueError("Invalid password format.")
        return value  # Preserve spaces and all accepted characters exactly.


class PublicUser(APIModel):
    id: Annotated[StrictInt, Field(gt=0)]
    username: Annotated[str, Field(pattern=r"^[a-z0-9_]{3,32}$")]
    created_at: AwareDatetime

    @field_validator("created_at")
    @classmethod
    def utc_timestamp(cls, value: datetime):
        return value.astimezone(UTC)


class LoginResponse(APIModel):
    token: Annotated[
        str,
        Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]{43}$", repr=False),
    ]
    token_type: Literal["bearer"] = "bearer"
    expires_at: AwareDatetime

    @field_validator("expires_at")
    @classmethod
    def utc_timestamp(cls, value: datetime):
        return value.astimezone(UTC)


class Health(APIModel):
    status: Literal["ok"] = "ok"


class ErrorDetail(APIModel):
    code: str
    message: str


class ErrorResponse(APIModel):
    error: ErrorDetail
