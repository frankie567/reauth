import datetime
import os
import typing

import sqlalchemy
from fastapi import Depends, HTTPException, Request, Response
from reauth.factors.email_otp import EmailOTPEnrollment
from reauth.identity_session import (
    ExpiredSessionException,
    IdentitySession,
    InvalidSessionTokenException,
)
from reauth.integrations.sqlalchemy.authentication_session import (
    SQLAlchemyAuthenticationSessionService,
)
from reauth.integrations.sqlalchemy.email_otp import SQLAlchemyEmailOTPFactor
from reauth.integrations.sqlalchemy.identity_session import (
    SQLAlchemyIdentitySessionService,
)
from reauth.timestamp import get_current_timestamp
from reauth.tokens import ChecksummedTokenProvider, HMACTokenVerifier

from database import (
    Connection,
    User,
    authentication_sessions,
    email_otps,
    identity_sessions,
    users,
)
from exceptions import SignInRequired

AUTH_COOKIE = "authentication_token"
ACCESS_COOKIE = "access_token"


def token_verifier() -> HMACTokenVerifier:
    return HMACTokenVerifier(
        current_key_id="1",
        keys={"1": bytes.fromhex(os.environ["TOKEN_KEY"])},
    )


def token_provider(prefix: str) -> ChecksummedTokenProvider:
    return ChecksummedTokenProvider(prefix=prefix, verifier=token_verifier())


# --8<-- [start:factor]
class EmailFactor(SQLAlchemyEmailOTPFactor):
    async def get_enrollment(self, identity_id: int) -> EmailOTPEnrollment | None:
        email = await self.connection.scalar(
            sqlalchemy.select(users.c.email)
            .where(users.c.id == identity_id)
            .with_for_update()
        )
        if email is None:
            return None
        return EmailOTPEnrollment(id=identity_id, identity_id=identity_id, email=email)


def get_email_factor(connection: Connection) -> EmailFactor:
    return EmailFactor(
        connection,
        email_otps,
        authentication_session_table=authentication_sessions,
        verifier=token_verifier(),
    )


EmailOTP = typing.Annotated[EmailFactor, Depends(get_email_factor)]
# --8<-- [end:factor]


def get_authentication_sessions(
    connection: Connection, email_factor: EmailOTP
) -> SQLAlchemyAuthenticationSessionService:
    return SQLAlchemyAuthenticationSessionService(
        connection,
        authentication_sessions,
        token_provider=token_provider("auth_"),
        policy=email_factor,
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
    return User(**row)


CurrentUser = typing.Annotated[User, Depends(get_current_user)]
