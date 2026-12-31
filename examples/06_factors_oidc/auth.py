import collections.abc
import datetime
import os
import typing

import sqlalchemy
from fastapi import Depends, HTTPException, Request, Response
from reauth.authentication_session import AnyOf
from reauth.factors.oauth2.state import InvalidStateException, OAuth2State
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
from reauth.integrations.sqlalchemy.oauth2 import SQLAlchemyOIDCFactor
from reauth.integrations.sqlalchemy.oauth2_state import SQLAlchemyOAuth2StateService
from reauth.integrations.sqlalchemy.password import SQLAlchemyPasswordFactor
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


def get_password_factor(connection: Connection) -> SQLAlchemyPasswordFactor:
    return SQLAlchemyPasswordFactor(
        connection, users, token_provider=token_provider("reset_")
    )


PasswordFactor = typing.Annotated[
    SQLAlchemyPasswordFactor, Depends(get_password_factor)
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
    identity_sessions: IdentitySessions,
) -> User:
    token = request.cookies.get(ACCESS_COOKIE, "")
    try:
        session = await identity_sessions.validate(token)
    except InvalidSessionTokenException, ExpiredSessionException:
        raise SignInRequired() from None
    row = (
        (
            await connection.execute(
                sqlalchemy.select(users.c.id, users.c.email).where(
                    users.c.id == session.identity_id
                )
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        await identity_sessions.revoke(token)
        raise SignInRequired()
    return User(**row, session_id=session.token_identifier)


CurrentUser = typing.Annotated[User, Depends(get_current_user)]


# --8<-- [start:link-state]
class OIDCStateService(SQLAlchemyOAuth2StateService):
    def __init__(
        self,
        connection: Connection,
        request: Request,
        identity_sessions: IdentitySessions,
    ) -> None:
        super().__init__(connection, states, token_provider=token_provider("state_"))
        self.request = request
        self.identity_sessions = identity_sessions

    async def consume(self, state: str) -> OAuth2State:
        attempt = await super().consume(state)
        if attempt.identity_id is not None:
            user = await get_current_user(
                self.request, self.connection, self.identity_sessions
            )
            session_id = (attempt.context or {}).get("session_id")
            if attempt.identity_id != user.id or session_id != user.session_id:
                raise InvalidStateException()
        return attempt


# --8<-- [end:link-state]


# --8<-- [start:provider]
def provider_configured() -> bool:
    return all(
        os.getenv(key)
        for key in ("OIDC_DISCOVERY_ENDPOINT", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET")
    )


async def get_optional_provider(
    connection: Connection,
    state_service: typing.Annotated[OIDCStateService, Depends()],
) -> collections.abc.AsyncIterator[SQLAlchemyOIDCFactor | None]:
    if not provider_configured():
        yield None
        return
    provider = SQLAlchemyOIDCFactor(
        connection,
        enrollments,
        identifier=os.environ["OIDC_DISCOVERY_ENDPOINT"],
        discovery_endpoint=os.environ["OIDC_DISCOVERY_ENDPOINT"],
        client_id=os.environ["OIDC_CLIENT_ID"],
        client_secret=os.environ["OIDC_CLIENT_SECRET"],
        state_service=state_service,
    )
    async with provider._get_client():
        yield provider


OptionalProvider = typing.Annotated[
    SQLAlchemyOIDCFactor | None, Depends(get_optional_provider, scope="function")
]


def get_provider(provider: OptionalProvider) -> SQLAlchemyOIDCFactor:
    if provider is None:
        raise HTTPException(503, "OpenID Connect is not configured.")
    return provider


Provider = typing.Annotated[SQLAlchemyOIDCFactor, Depends(get_provider)]
# --8<-- [end:provider]


# --8<-- [start:policy]
def get_authentication_sessions(
    connection: Connection, password_factor: PasswordFactor, provider: OptionalProvider
) -> SQLAlchemyAuthenticationSessionService:
    return SQLAlchemyAuthenticationSessionService(
        connection,
        authentication_sessions,
        token_provider=token_provider("auth_"),
        policy=AnyOf(password_factor, provider) if provider else password_factor,
    )


AuthenticationSessions = typing.Annotated[
    SQLAlchemyAuthenticationSessionService, Depends(get_authentication_sessions)
]
# --8<-- [end:policy]
