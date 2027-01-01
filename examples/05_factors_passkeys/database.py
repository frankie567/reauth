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
from reauth.integrations.sqlalchemy.webauthn import (
    create_webauthn_enrollment_table,
    create_webauthn_state_table,
)
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from exceptions import SignInRequired

metadata = sqlalchemy.MetaData()
users = sqlalchemy.Table(
    "users",
    metadata,
    sqlalchemy.Column("id", sqlalchemy.String(32), primary_key=True),
    sqlalchemy.Column("username", sqlalchemy.String(64), nullable=False, unique=True),
)
authentication_sessions = create_authentication_session_table(
    metadata, identity_id_type=sqlalchemy.String(32)
)
identity_sessions = create_identity_session_table(
    metadata, identity_id_type=sqlalchemy.String(32)
)


credentials = create_webauthn_enrollment_table(
    metadata, identity_id_type=sqlalchemy.String(32)
)
credentials.append_column(
    sqlalchemy.Column(
        "label", sqlalchemy.String(64), nullable=False, default="My passkey"
    )
)
states = create_webauthn_state_table(
    metadata,
    name="passkey_challenges",
    identity_id_type=sqlalchemy.String(32),
    session_id_type=sqlalchemy.String(255),
)


@dataclasses.dataclass
class User:
    id: str
    username: str
    session_id: str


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
