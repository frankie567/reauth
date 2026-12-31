import datetime
import os
import typing

import sqlalchemy
from fastapi import Depends, HTTPException, Request, Response
from reauth.authentication_session import AnyOf, IfEnrolled, Sequence
from reauth.identity_session import (
    ExpiredSessionException,
    InvalidSessionTokenException,
)
from reauth.integrations.sqlalchemy.authentication_session import (
    SQLAlchemyAuthenticationSessionService,
)
from reauth.integrations.sqlalchemy.backup_codes import SQLAlchemyBackupCodesFactor
from reauth.integrations.sqlalchemy.identity_session import (
    SQLAlchemyIdentitySessionService,
)
from reauth.integrations.sqlalchemy.password import SQLAlchemyPasswordFactor
from reauth.integrations.sqlalchemy.totp import SQLAlchemyTOTPFactor
from reauth.timestamp import get_current_timestamp
from reauth.tokens import ChecksummedTokenProvider, HMACTokenVerifier

from database import (
    Connection,
    User,
    authentication_sessions,
    backup_codes_enrollments,
    identity_sessions,
    totp_enrollments,
    users,
)
from exceptions import SignInRequired

ACCESS_COOKIE = "access_token"
AUTH_COOKIE = "authentication_token"


# --8<-- [start:verifier]
def token_verifier() -> HMACTokenVerifier:
    return HMACTokenVerifier(
        current_key_id="1",
        keys={"1": bytes.fromhex(os.environ["TOKEN_KEY"])},
    )


# --8<-- [end:verifier]


def token_provider(prefix: str) -> ChecksummedTokenProvider:
    return ChecksummedTokenProvider(prefix=prefix, verifier=token_verifier())


def get_password_factor(connection: Connection) -> SQLAlchemyPasswordFactor:
    return SQLAlchemyPasswordFactor(
        connection, users, token_provider=token_provider("reset_")
    )


PasswordFactor = typing.Annotated[
    SQLAlchemyPasswordFactor, Depends(get_password_factor)
]


# --8<-- [start:factors]
def get_totp_factor(connection: Connection) -> SQLAlchemyTOTPFactor:
    return SQLAlchemyTOTPFactor(connection, totp_enrollments)


TOTPFactor = typing.Annotated[SQLAlchemyTOTPFactor, Depends(get_totp_factor)]


def get_backup_codes_factor(connection: Connection) -> SQLAlchemyBackupCodesFactor:
    return SQLAlchemyBackupCodesFactor(
        connection, backup_codes_enrollments, verifier=token_verifier()
    )


BackupCodesFactor = typing.Annotated[
    SQLAlchemyBackupCodesFactor, Depends(get_backup_codes_factor)
]
# --8<-- [end:factors]


# --8<-- [start:policy]
def get_authentication_sessions(
    connection: Connection,
    password_factor: PasswordFactor,
    totp: TOTPFactor,
    backup_codes: BackupCodesFactor,
) -> SQLAlchemyAuthenticationSessionService:
    return SQLAlchemyAuthenticationSessionService(
        connection,
        authentication_sessions,
        token_provider=token_provider("auth_"),
        policy=Sequence(password_factor, IfEnrolled(AnyOf(totp, backup_codes))),
    )


AuthenticationSessions = typing.Annotated[
    SQLAlchemyAuthenticationSessionService, Depends(get_authentication_sessions)
]
# --8<-- [end:policy]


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
    name: str,
    token: str,
    expires_at: int,
) -> None:
    secure = os.environ.get("COOKIE_SECURE", "true") == "true"
    response.set_cookie(
        name,
        token,
        max_age=max(0, expires_at - get_current_timestamp()),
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
    return User(**row, verified_factors=session.verified_factors)


CurrentUser = typing.Annotated[User, Depends(get_current_user)]
