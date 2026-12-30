import datetime
import os
import typing

from fastapi import Depends
from reauth.integrations.sqlalchemy.authentication_session import (
    SQLAlchemyAuthenticationSessionService,
)
from reauth.integrations.sqlalchemy.identity_session import (
    SQLAlchemyIdentitySessionService,
)
from reauth.integrations.sqlalchemy.password import SQLAlchemyPasswordFactor
from reauth.tokens import ChecksummedTokenProvider, HMACTokenVerifier

from database import Connection, authentication_sessions, identity_sessions, users


def token_provider(prefix: str) -> ChecksummedTokenProvider:
    verifier = HMACTokenVerifier(
        current_key_id="1",
        keys={"1": bytes.fromhex(os.environ["TOKEN_KEY"])},
    )
    return ChecksummedTokenProvider(prefix=prefix, verifier=verifier)


def get_password_factor(connection: Connection) -> SQLAlchemyPasswordFactor:
    return SQLAlchemyPasswordFactor(
        connection, users, token_provider=token_provider("reset_")
    )


PasswordFactor = typing.Annotated[
    SQLAlchemyPasswordFactor, Depends(get_password_factor)
]


def get_authentication_sessions(
    connection: Connection, password_factor: PasswordFactor
) -> SQLAlchemyAuthenticationSessionService:
    return SQLAlchemyAuthenticationSessionService(
        connection,
        authentication_sessions,
        token_provider=token_provider("auth_"),
        policy=password_factor,
    )


AuthenticationSessions = typing.Annotated[
    SQLAlchemyAuthenticationSessionService, Depends(get_authentication_sessions)
]


# --8<-- [start:lifetime]
def get_identity_sessions(connection: Connection) -> SQLAlchemyIdentitySessionService:
    return SQLAlchemyIdentitySessionService(
        connection,
        identity_sessions,
        token_provider=token_provider("access_"),
        refresh_token_provider=token_provider("refresh_"),
        default_lifetime=datetime.timedelta(minutes=5),
        default_refresh_token_lifetime=datetime.timedelta(hours=1),
    )


IdentitySessions = typing.Annotated[
    SQLAlchemyIdentitySessionService, Depends(get_identity_sessions)
]


# --8<-- [end:lifetime]
