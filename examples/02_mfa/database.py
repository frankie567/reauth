import contextlib
import dataclasses
import os
import typing

import sqlalchemy
from fastapi import Depends, FastAPI, Request
from reauth.authentication_session import PolicyChangedException
from reauth.integrations.sqlalchemy.authentication_session import (
    create_authentication_session_table,
)
from reauth.integrations.sqlalchemy.backup_codes import (
    create_backup_codes_enrollment_table,
)
from reauth.integrations.sqlalchemy.identity_session import (
    create_identity_session_table,
)
from reauth.integrations.sqlalchemy.totp import create_totp_enrollment_table
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from exceptions import SignInRequired

metadata = sqlalchemy.MetaData()
users = sqlalchemy.Table(
    "users",
    metadata,
    sqlalchemy.Column("id", sqlalchemy.Integer, primary_key=True),
    sqlalchemy.Column("email", sqlalchemy.String(320), nullable=False, unique=True),
    sqlalchemy.Column("password_hash", sqlalchemy.Text, nullable=True),
    sqlalchemy.Column("reset_token_identifier", sqlalchemy.String(255), unique=True),
    sqlalchemy.Column("reset_token_verifier", sqlalchemy.Text),
    sqlalchemy.Column("reset_token_expires_at", sqlalchemy.BigInteger),
)
authentication_sessions = create_authentication_session_table(metadata)
identity_sessions = create_identity_session_table(metadata)
# --8<-- [start:enrollments]
totp_enrollments = create_totp_enrollment_table(metadata)
backup_codes_enrollments = create_backup_codes_enrollment_table(metadata)
# --8<-- [end:enrollments]


@dataclasses.dataclass
class User:
    id: int
    email: str
    verified_factors: list[str]


def create_engine():
    url = sqlalchemy.make_url(
        os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///example.db")
    )
    if url.drivername in {"postgres", "postgresql"}:
        url = url.set(drivername="postgresql+psycopg")
    return create_async_engine(
        url,
        connect_args={"autocommit": False}
        if url.get_backend_name() == "sqlite"
        else {},
    )


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    engine = create_engine()
    app.state.engine = engine
    try:
        async with engine.begin() as connection:
            await connection.run_sync(metadata.create_all)
        yield
    finally:
        await engine.dispose()


# --8<-- [start:transaction]
async def get_connection(request: Request):
    async with request.app.state.engine.begin() as connection:
        try:
            yield connection
        except SignInRequired, PolicyChangedException:
            # Keep the revocation or deletion when sign-in must restart.
            await connection.commit()
            raise


# --8<-- [end:transaction]


Connection = typing.Annotated[
    AsyncConnection, Depends(get_connection, scope="function")
]
