import logging
import os
import pathlib
import secrets
import typing

import sqlalchemy
import sqlalchemy.exc
import webauthn
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reauth.authentication_session import AuthenticationSessionException
from reauth.factors.webauthn.state import WebAuthnException
from reauth.logging import configure_logger
from webauthn.helpers.structs import (
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialRequestOptions,
)

from auth import (
    ACCESS_COOKIE,
    AuthenticationSessions,
    CurrentUser,
    IdentitySessions,
    Passkeys,
    get_current_user,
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


def challenge(
    options: PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions,
    token: str,
    state: str,
):
    response = Response(
        webauthn.options_to_json(options), media_type="application/json"
    )
    for name, value in (("authentication", token), ("state", state)):
        response.set_cookie(
            name,
            value,
            secure=os.getenv("COOKIE_SECURE", "true") == "true",
            httponly=True,
            samesite="strict",
            max_age=300,
        )
    return response


# --8<-- [start:register]
@app.post("/register/start", dependencies=[Depends(require_same_origin)])
async def register(
    username: typing.Annotated[str, Form(pattern=r"^[a-zA-Z0-9_-]{1,64}$")],
    connection: Connection,
    sessions: AuthenticationSessions,
    passkeys: Passkeys,
):
    if await connection.scalar(
        sqlalchemy.select(users.c.id).where(users.c.username == username)
    ):
        raise HTTPException(409, "Choose another username")
    token, session = await sessions.start(username=username)
    state, options = await passkeys.start_enrollment(
        session_id=session.id, identity_id=secrets.token_hex(16), user_name=username
    )
    return challenge(options, token, state)


# --8<-- [end:register]


@app.post("/add/start", dependencies=[Depends(require_same_origin)])
async def add(user: CurrentUser, sessions: AuthenticationSessions, passkeys: Passkeys):
    token, session = await sessions.start(owner=user.id)
    state, options = await passkeys.start_enrollment(
        session_id=session.id, identity_id=user.id, user_name=user.username
    )
    return challenge(options, token, state)


# --8<-- [start:discover]
@app.post("/sign-in/start", dependencies=[Depends(require_same_origin)])
async def discover(sessions: AuthenticationSessions, passkeys: Passkeys):
    token, session = await sessions.start()
    state, options = await passkeys.start_authentication(session_id=session.id)
    return challenge(options, token, state)


# --8<-- [end:discover]


# --8<-- [start:finish]
@app.post("/finish", dependencies=[Depends(require_same_origin)])
async def finish(
    request: Request,
    credential: dict[str, typing.Any],
    connection: Connection,
    passkeys: Passkeys,
    sessions: AuthenticationSessions,
    identities: IdentitySessions,
):
    token = request.cookies.get("authentication", "")
    state = request.cookies.get("state", "")
    try:
        session = await sessions.validate(token)
        if session.context:
            if "owner" in session.context:
                user = await get_current_user(request, connection, identities)
                if session.context["owner"] != user.id:
                    raise HTTPException(403, "Account changed")
            enrollment = await passkeys.finish_enrollment(
                state_token=state, session_id=session.id, credential=credential
            )
            if "username" in session.context:
                try:
                    async with connection.begin_nested():
                        await connection.execute(
                            users.insert().values(
                                id=enrollment.identity_id,
                                username=session.context["username"],
                            )
                        )
                except sqlalchemy.exc.IntegrityError:
                    await passkeys.delete(enrollment)
                    await sessions.delete(session)
                    return JSONResponse(
                        {"detail": "Choose another username"}, status_code=409
                    )

            await sessions.delete(session)
            return {"next": "/sign-in" if "username" in session.context else "/"}
        enrollment = await passkeys.finish_authentication(
            state_token=state, session_id=session.id, credential=credential
        )
        await sessions.advance(token, enrollment.identity_id, passkeys)
        identity_id, factors = await sessions.complete(token)
    except WebAuthnException, AuthenticationSessionException:
        return JSONResponse(
            {"detail": "Passkey verification failed. Start again."}, status_code=400
        )
    access, _, identity = await identities.issue(identity_id, verified_factors=factors)
    response = JSONResponse({"next": "/"})
    set_session_cookie(response, access, identity)
    return response


# --8<-- [end:finish]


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
