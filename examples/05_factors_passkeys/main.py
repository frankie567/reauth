import logging
import os
import pathlib
import secrets
import typing

import sqlalchemy
import sqlalchemy.exc
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reauth.authentication_session import AuthenticationSessionException
from reauth.factors.webauthn import WebAuthnException
from reauth.logging import configure_logger

from auth import (
    ACCESS_COOKIE,
    AuthenticationSessions,
    CurrentUser,
    IdentitySessions,
    Passkeys,
    require_same_origin,
    set_session_cookie,
)
from database import Connection, credentials, lifespan, users
from exceptions import SignInRequired

configure_logger(level=logging.INFO)

app = FastAPI(lifespan=lifespan)
app.mount(
    "/static",
    StaticFiles(directory=pathlib.Path(__file__).parent / "static"),
    name="static",
)
templates = Jinja2Templates(directory=pathlib.Path(__file__).parent / "templates")


@app.middleware("http")
async def prevent_caching(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(SignInRequired)
async def sign_in_required(request: Request, error: SignInRequired):
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    return response


@app.get("/sign-in")
async def sign_in(request: Request):
    return templates.TemplateResponse(request, "sign_in.html")


def challenge(options: dict[str, typing.Any], **cookies: str) -> JSONResponse:
    response = JSONResponse(options)
    for name, value in cookies.items():
        response.set_cookie(
            name,
            value,
            secure=os.getenv("COOKIE_SECURE", "true") == "true",
            httponly=True,
            samesite="strict",
            max_age=300,
        )
    return response


def verification_failed() -> JSONResponse:
    return JSONResponse(
        {"detail": "Passkey verification failed. Start again."}, status_code=400
    )


# --8<-- [start:register]
async def username_taken(connection: Connection, username: str) -> bool:
    query = sqlalchemy.select(users.c.id).where(users.c.username == username)
    return await connection.scalar(query) is not None


@app.post("/register/start", dependencies=[Depends(require_same_origin)])
async def register(
    username: typing.Annotated[str, Form(pattern=r"^[a-zA-Z0-9_-]{1,64}$")],
    connection: Connection,
    authentication_sessions: AuthenticationSessions,
    passkeys: Passkeys,
):
    if await username_taken(connection, username):
        raise HTTPException(409, "Choose another username")
    token, session = await authentication_sessions.start(username=username)
    state, options = await passkeys.start_enrollment(
        session_id=session.token_identifier,
        identity_id=secrets.token_hex(16),
        user_name=username,
    )
    return challenge(options, authentication=token, state=state)


# --8<-- [end:register]


# --8<-- [start:finish_registration]
@app.post("/register/finish", dependencies=[Depends(require_same_origin)])
async def finish_registration(
    request: Request,
    credential: dict[str, typing.Any],
    connection: Connection,
    authentication_sessions: AuthenticationSessions,
    passkeys: Passkeys,
):
    try:
        session = await authentication_sessions.validate(
            request.cookies.get("authentication", "")
        )
        enrollment = await passkeys.finish_enrollment(
            state_token=request.cookies.get("state", ""),
            session_id=session.token_identifier,
            credential=credential,
        )
    except WebAuthnException, AuthenticationSessionException:
        return verification_failed()

    await authentication_sessions.delete(session)
    username = session.context["username"]
    try:
        async with connection.begin_nested():
            await connection.execute(
                users.insert().values(id=enrollment.identity_id, username=username)
            )
    except sqlalchemy.exc.IntegrityError:
        if not await username_taken(connection, username):
            raise
        await passkeys.delete(enrollment)
        return JSONResponse({"detail": "Choose another username"}, status_code=409)
    return {"next": "/sign-in"}


# --8<-- [end:finish_registration]


# --8<-- [start:discover]
@app.post("/sign-in/start", dependencies=[Depends(require_same_origin)])
async def discover(authentication_sessions: AuthenticationSessions, passkeys: Passkeys):
    token, session = await authentication_sessions.start()
    state, options = await passkeys.start_authentication(
        session_id=session.token_identifier
    )
    return challenge(options, authentication=token, state=state)


# --8<-- [end:discover]


# --8<-- [start:finish_sign_in]
@app.post("/sign-in/finish", dependencies=[Depends(require_same_origin)])
async def finish_sign_in(
    request: Request,
    credential: dict[str, typing.Any],
    passkeys: Passkeys,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
):
    token = request.cookies.get("authentication", "")
    try:
        session = await authentication_sessions.validate(token)
        enrollment = await passkeys.finish_authentication(
            state_token=request.cookies.get("state", ""),
            session_id=session.token_identifier,
            credential=credential,
        )
        await authentication_sessions.advance(token, enrollment.identity_id, passkeys)
        identity_id, factors = await authentication_sessions.complete(token)
    except WebAuthnException, AuthenticationSessionException:
        return verification_failed()
    access, _, identity = await identity_sessions.issue(
        identity_id, verified_factors=factors
    )
    response = JSONResponse({"next": "/"})
    set_session_cookie(response, access, identity)
    return response


# --8<-- [end:finish_sign_in]


@app.get("/")
async def account(request: Request, user: CurrentUser, connection: Connection):
    rows = await connection.execute(
        sqlalchemy.select(credentials.c.id, credentials.c.label)
        .where(credentials.c.identity_id == user.id)
        .order_by(credentials.c.id)
    )
    return templates.TemplateResponse(
        request, "account.html", {"user": user, "keys": rows.all()}
    )


# --8<-- [start:add]
@app.post("/add/start", dependencies=[Depends(require_same_origin)])
async def add(user: CurrentUser, passkeys: Passkeys):
    state, options = await passkeys.start_enrollment(
        session_id=user.session_id, identity_id=user.id, user_name=user.username
    )
    return challenge(options, state=state)


@app.post("/add/finish", dependencies=[Depends(require_same_origin)])
async def finish_add(
    request: Request,
    credential: dict[str, typing.Any],
    user: CurrentUser,
    passkeys: Passkeys,
):
    try:
        await passkeys.finish_enrollment(
            state_token=request.cookies.get("state", ""),
            session_id=user.session_id,
            credential=credential,
        )
    except WebAuthnException:
        return verification_failed()
    return {"next": "/"}


# --8<-- [end:add]


@app.post("/keys/{key_id}/rename", dependencies=[Depends(require_same_origin)])
async def rename(
    key_id: int,
    user: CurrentUser,
    connection: Connection,
    label: typing.Annotated[str, Form(min_length=1, max_length=64)],
):
    await connection.execute(
        credentials.update()
        .where(credentials.c.id == key_id, credentials.c.identity_id == user.id)
        .values(label=label)
    )
    return RedirectResponse("/", status_code=303)


# --8<-- [start:remove]
@app.post("/keys/{key_id}/remove", dependencies=[Depends(require_same_origin)])
async def remove(key_id: int, user: CurrentUser, passkeys: Passkeys):
    keys = await passkeys.get_enrollments(user.id)
    key = next((key for key in keys if key.id == key_id), None)
    if key is None:
        raise HTTPException(404, "Unknown passkey")
    if len(keys) == 1:
        raise HTTPException(409, "Add another passkey first")
    await passkeys.delete(key)
    return RedirectResponse("/", status_code=303)


# --8<-- [end:remove]
@app.post("/sign-out", dependencies=[Depends(require_same_origin)])
async def sign_out(request: Request, identity_sessions: IdentitySessions):
    if token := request.cookies.get(ACCESS_COOKIE):
        await identity_sessions.revoke(token)
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    return response
