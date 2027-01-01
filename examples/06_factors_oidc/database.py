import contextlib
import dataclasses
import os
import typing

import sqlalchemy
from fastapi import Depends, FastAPI, Request
from reauth.integrations.sqlalchemy.authentication_session import (
    create_authentication_session_table,
)
from reauth.integrations.sqlalchemy.identity_session import (
    create_identity_session_table,
)
from reauth.integrations.sqlalchemy.oauth2 import create_oauth2_enrollment_table
from reauth.integrations.sqlalchemy.oauth2_state import create_oauth2_state_table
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


enrollments = create_oauth2_enrollment_table(metadata)
states = create_oauth2_state_table(metadata)


@dataclasses.dataclass
class User:
    id: int
    email: str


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
    for name in ("OIDC_DISCOVERY_ENDPOINT", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET"):
        if not os.environ.get(name):
            raise RuntimeError(f"Set {name} to enable OpenID Connect")
    engine = create_engine()
    app.state.engine = engine
    try:
        async with engine.begin() as connection:
            await connection.run_sync(metadata.create_all)
        yield
    finally:
        await engine.dispose()


async def get_connection(request: Request):
    async with request.app.state.engine.begin() as connection:
        try:
            yield connection
        except SignInRequired:
            # Commit the revocation when the session belongs to a missing user.
            await connection.commit()
            raise


Connection = typing.Annotated[
    AsyncConnection, Depends(get_connection, scope="function")
]
