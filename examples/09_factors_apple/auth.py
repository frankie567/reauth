import collections.abc
import datetime
import os
import typing

import sqlalchemy
from fastapi import Depends, HTTPException, Request, Response
from reauth.identity_session import (
    ExpiredSessionException,
    IdentitySession,
    InvalidSessionTokenException,
)
from reauth.integrations.sqlalchemy.authentication_session import (
    SQLAlchemyAuthenticationSessionService,
)
from reauth.integrations.sqlalchemy.identity_session import (
    SQLAlchemyIdentitySessionService,
)
from reauth.integrations.sqlalchemy.oauth2 import SQLAlchemyAppleOAuth2Factor
from reauth.integrations.sqlalchemy.oauth2_state import SQLAlchemyOAuth2StateService
from reauth.timestamp import get_current_timestamp
from reauth.tokens import ChecksummedTokenProvider, HMACTokenVerifier

from database import (
    Connection,
    User,
    authentication_sessions,
    enrollments,
    identity_sessions,
    states,
    users,
)
from exceptions import SignInRequired

ACCESS_COOKIE = "access_token"


def token_provider(prefix: str) -> ChecksummedTokenProvider:
    verifier = HMACTokenVerifier(
        current_key_id="1",
        keys={"1": bytes.fromhex(os.environ["TOKEN_KEY"])},
    )
    return ChecksummedTokenProvider(prefix=prefix, verifier=verifier)


# --8<-- [start:provider]
def provider_configured() -> bool:
    return all(
        os.getenv(key)
        for key in (
            "APPLE_CLIENT_ID",
            "APPLE_TEAM_ID",
            "APPLE_KEY_ID",
            "APPLE_PRIVATE_KEY",
        )
    )


async def get_provider(
    connection: Connection,
) -> collections.abc.AsyncIterator[SQLAlchemyAppleOAuth2Factor]:
    if not provider_configured():
        raise HTTPException(503, "Sign-in is not configured.")
    provider = SQLAlchemyAppleOAuth2Factor(
        connection,
        enrollments,
        client_id=os.environ["APPLE_CLIENT_ID"],
        team_id=os.environ["APPLE_TEAM_ID"],
        key_id=os.environ["APPLE_KEY_ID"],
        key_value=os.environ["APPLE_PRIVATE_KEY"],
        state_service=SQLAlchemyOAuth2StateService(
            connection, states, token_provider=token_provider("state_")
        ),
    )
    async with provider._get_client():
        yield provider


Provider = typing.Annotated[
    SQLAlchemyAppleOAuth2Factor, Depends(get_provider, scope="function")
]
# --8<-- [end:provider]


def get_authentication_sessions(
    connection: Connection, provider: Provider
) -> SQLAlchemyAuthenticationSessionService:
    return SQLAlchemyAuthenticationSessionService(
        connection,
        authentication_sessions,
        token_provider=token_provider("auth_"),
        policy=provider,
    )


AuthenticationSessions = typing.Annotated[
    SQLAlchemyAuthenticationSessionService, Depends(get_authentication_sessions)
]


def get_identity_sessions(connection: Connection) -> SQLAlchemyIdentitySessionService:
    return SQLAlchemyIdentitySessionService(
        connection,
        identity_sessions,
        token_provider=token_provider("access_"),
        refresh_token_provider=token_provider("refresh_"),
        default_lifetime=datetime.timedelta(hours=12),
    )


IdentitySessions = typing.Annotated[
    SQLAlchemyIdentitySessionService, Depends(get_identity_sessions)
]


def set_session_cookie(
    response: Response,
    access_token: str,
    session: IdentitySession,
) -> None:
    secure = os.environ.get("COOKIE_SECURE", "true") == "true"
    response.set_cookie(
        ACCESS_COOKIE,
        access_token,
        max_age=max(0, session.expires_at - get_current_timestamp()),
        httponly=True,
        secure=secure,
        samesite="lax",
    )


def require_same_origin(request: Request) -> None:
    if request.headers.get("origin") != os.environ.get(
        "APP_ORIGIN", "http://localhost:8000"
    ):
        raise HTTPException(status_code=403, detail="Invalid form origin")


async def get_current_user(
    request: Request,
    connection: Connection,
    sessions: IdentitySessions,
) -> User:
    token = request.cookies.get(ACCESS_COOKIE, "")
    try:
        session = await sessions.validate(token)
    except InvalidSessionTokenException, ExpiredSessionException:
        raise SignInRequired() from None
    row = (
        (
            await connection.execute(
                sqlalchemy.select(users.c.id).where(users.c.id == session.identity_id)
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        await sessions.revoke(token)
        raise SignInRequired()
    return User(**row)


CurrentUser = typing.Annotated[User, Depends(get_current_user)]
