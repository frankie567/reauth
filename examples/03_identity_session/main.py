import logging
import pathlib
import typing

import sqlalchemy
import sqlalchemy.exc
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from reauth.factors.password import (
    InvalidPasswordException,
    NotEnrolledPasswordException,
)
from reauth.identity_session import (
    ExpiredRefreshTokenException,
    ExpiredSessionException,
    InvalidRefreshTokenException,
    InvalidSessionTokenException,
    ReusedRefreshTokenException,
)
from reauth.logging import configure_logger

from auth import AuthenticationSessions, IdentitySessions, PasswordFactor
from database import Connection, lifespan, users
from forms import CredentialsForm, RefreshForm

configure_logger(level=logging.INFO)
app = FastAPI(title="Reauth · API sessions", lifespan=lifespan)


@app.get("/", include_in_schema=False)
async def index():
    return RedirectResponse("/demo")


@app.get("/demo", include_in_schema=False)
async def demo():
    return FileResponse(pathlib.Path(__file__).with_name("demo.html"))


@app.middleware("http")
async def prevent_caching(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def invalid_input(request: Request, error: RequestValidationError):
    return JSONResponse({"detail": "Invalid request"}, status_code=422)


@app.post("/sign-up", status_code=201)
async def sign_up(
    form: CredentialsForm, connection: Connection, password_factor: PasswordFactor
):
    try:
        result = await connection.execute(users.insert().values(email=form.email))
    except sqlalchemy.exc.IntegrityError:
        raise HTTPException(409, "Email already registered") from None
    assert result.inserted_primary_key is not None
    await password_factor.enroll(result.inserted_primary_key[0], form.password)
    return {"email": form.email}


# --8<-- [start:issue]
@app.post("/sign-in")
async def sign_in(
    form: CredentialsForm,
    connection: Connection,
    password_factor: PasswordFactor,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
):
    token, _ = await authentication_sessions.start()
    user_id = await connection.scalar(
        sqlalchemy.select(users.c.id).where(users.c.email == form.email)
    )
    try:
        enrollment = await password_factor.verify(user_id, form.password)
    except InvalidPasswordException, NotEnrolledPasswordException:
        raise HTTPException(401, "Invalid email or password") from None
    await authentication_sessions.advance(
        token, enrollment.identity_id, password_factor
    )
    identity_id, factors = await authentication_sessions.complete(token)
    access_token, refresh_token, session = await identity_sessions.issue(
        identity_id, verified_factors=factors, refresh_token=True
    )
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_at": session.expires_at,
    }


# --8<-- [end:issue]


# --8<-- [start:me]
Bearer = typing.Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())]


@app.get("/me")
async def me(bearer: Bearer, identity_sessions: IdentitySessions):
    try:
        session = await identity_sessions.validate(bearer.credentials)
    except InvalidSessionTokenException, ExpiredSessionException:
        raise HTTPException(
            401, "Sign in again", headers={"WWW-Authenticate": "Bearer"}
        ) from None
    return {"id": session.identity_id, "factors": session.verified_factors}


# --8<-- [end:me]


# --8<-- [start:refresh]
@app.post("/refresh")
async def refresh(form: RefreshForm, identity_sessions: IdentitySessions):
    try:
        access_token, refresh_token, session = await identity_sessions.refresh(
            form.refresh_token
        )
    except (
        InvalidRefreshTokenException,
        ExpiredRefreshTokenException,
        ReusedRefreshTokenException,
    ):
        # Return normally so the transaction commits any family revocation.
        return JSONResponse({"detail": "Sign in again"}, status_code=401)
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_at": session.expires_at,
    }


# --8<-- [end:refresh]


# --8<-- [start:revoke]
@app.post("/sign-out", status_code=204)
async def sign_out(bearer: Bearer, identity_sessions: IdentitySessions):
    await identity_sessions.revoke(bearer.credentials)
    return Response(status_code=204)


# --8<-- [end:revoke]
