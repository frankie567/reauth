import datetime
import logging
import os
import pathlib
import typing

import sqlalchemy
import sqlalchemy.exc
from fastapi import BackgroundTasks, Depends, FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reauth.factors.password import (
    InvalidPasswordException,
    InvalidPasswordResetTokenException,
    NotEnrolledPasswordException,
)
from reauth.logging import configure_logger
from reauth.timestamp import get_current_timestamp
from starlette.datastructures import URL

from auth import (
    ACCESS_COOKIE,
    AuthenticationSessions,
    CurrentUser,
    IdentitySessions,
    PasswordFactor,
    require_same_origin,
    set_session_cookie,
)
from database import Connection, identity_sessions, lifespan, users
from exceptions import SignInRequired
from forms import CredentialsForm, EmailForm, ResetForm, SignInForm
from notifications.email import send_email

# --8<-- [start:logging]
configure_logger(level=logging.INFO)
logging.getLogger("uvicorn.access").disabled = True
# --8<-- [end:logging]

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


# --8<-- [start:handlers]
@app.exception_handler(SignInRequired)
async def sign_in_required(request: Request, error: SignInRequired):
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    return response


@app.exception_handler(RequestValidationError)
async def invalid_form(request: Request, error: RequestValidationError):
    if request.url.path in {"/forgot-password", "/reset-password"}:
        return templates.TemplateResponse(
            request,
            "forgot.html",
            {"error": "Check your details and request a new link."},
            status_code=422,
        )
    template = "sign_up.html" if request.url.path == "/sign-up" else "sign_in.html"
    return templates.TemplateResponse(
        request,
        template,
        {"error": "Enter a valid email and a password of 1–1024 characters."},
        status_code=422,
    )


# --8<-- [end:handlers]


# --8<-- [start:sign-up]
@app.get("/sign-up")
async def sign_up_form(request: Request):
    return templates.TemplateResponse(request, "sign_up.html")


@app.post("/sign-up", dependencies=[Depends(require_same_origin)])
async def sign_up(
    request: Request,
    connection: Connection,
    password_factor: PasswordFactor,
    form: typing.Annotated[CredentialsForm, Form()],
):
    try:
        async with connection.begin_nested():
            result = await connection.execute(
                sqlalchemy.insert(users).values(email=form.email)
            )
    except sqlalchemy.exc.IntegrityError:
        return templates.TemplateResponse(
            request,
            "sign_up.html",
            {"error": "An account with this email already exists."},
            status_code=409,
        )
    assert result.inserted_primary_key is not None
    await password_factor.enroll(result.inserted_primary_key[0], form.password)
    return RedirectResponse("/sign-in", status_code=303)


# --8<-- [end:sign-up]


# --8<-- [start:sign-in]
@app.get("/sign-in")
async def sign_in_form(request: Request):
    return templates.TemplateResponse(request, "sign_in.html")


@app.post("/sign-in", dependencies=[Depends(require_same_origin)])
async def sign_in(
    request: Request,
    connection: Connection,
    password_factor: PasswordFactor,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
    form: typing.Annotated[SignInForm, Form()],
):
    authentication_token, _ = await authentication_sessions.start()
    user_id = await connection.scalar(
        sqlalchemy.select(users.c.id).where(users.c.email == form.email)
    )
    try:
        enrollment = await password_factor.verify(user_id, form.password)
    except InvalidPasswordException, NotEnrolledPasswordException:
        await connection.rollback()
        return templates.TemplateResponse(
            request,
            "sign_in.html",
            {"error": "Invalid email or password."},
            status_code=401,
        )
    await authentication_sessions.advance(
        authentication_token, enrollment.identity_id, password_factor
    )
    identity_id, verified_factors = await authentication_sessions.complete(
        authentication_token
    )
    token, _, session = await identity_sessions.issue(
        identity_id,
        verified_factors=verified_factors,
        lifetime=datetime.timedelta(days=30) if form.remember_me else None,
    )
    response = RedirectResponse("/", status_code=303)
    set_session_cookie(response, token, session)
    return response


# --8<-- [end:sign-in]


# --8<-- [start:account]
@app.get("/", response_class=HTMLResponse)
async def account(user: CurrentUser):
    return templates.get_template("account.html").render(user=user)


# --8<-- [end:account]


# --8<-- [start:sign-out]
@app.post("/sign-out", dependencies=[Depends(require_same_origin)])
async def sign_out(request: Request, identity_sessions: IdentitySessions):
    if token := request.cookies.get(ACCESS_COOKIE):
        await identity_sessions.revoke(token)
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    return response


# --8<-- [end:sign-out]


@app.get("/forgot-password")
async def forgot_form(request: Request):
    return templates.TemplateResponse(request, "forgot.html")


# --8<-- [start:forgot]
@app.post("/forgot-password", dependencies=[Depends(require_same_origin)])
async def forgot_password(
    request: Request,
    connection: Connection,
    password_factor: PasswordFactor,
    background: BackgroundTasks,
    form: typing.Annotated[EmailForm, Form()],
):
    user_id = await connection.scalar(
        sqlalchemy.select(users.c.id).where(users.c.email == form.email)
    )
    response = templates.TemplateResponse(request, "forgot.html", {"sent": True})
    if user_id is None:
        return response
    try:
        token = await password_factor.forgot_password(user_id)
    except NotEnrolledPasswordException:
        return response

    reset_path = request.url_for("reset_form").path
    link = (
        URL(os.environ["APP_ORIGIN"])
        .replace(path=reset_path)
        .include_query_params(token=token)
    )
    background.add_task(
        send_email,
        form.email,
        "Reset your password",
        f"Choose a new password within 30 minutes:\n{link}\n\nIf you didn't request this, ignore this email.",
    )
    return response


# --8<-- [end:forgot]


# --8<-- [start:reset]
@app.get("/reset-password")
async def reset_form(request: Request, token: str):
    return templates.TemplateResponse(
        request, "reset.html", {"token": token}, headers={"Referrer-Policy": "origin"}
    )


@app.post("/reset-password", dependencies=[Depends(require_same_origin)])
async def reset_password(
    request: Request,
    connection: Connection,
    password_factor: PasswordFactor,
    form: typing.Annotated[ResetForm, Form()],
):
    try:
        enrollment = await password_factor.reset_password(form.token, form.password)
    except InvalidPasswordResetTokenException:
        return templates.TemplateResponse(
            request,
            "forgot.html",
            {"error": "Invalid or expired link. Request another one."},
            status_code=400,
        )
    await connection.execute(
        identity_sessions.update()
        .where(
            identity_sessions.c.identity_id == enrollment.identity_id,
            identity_sessions.c.revoked_at.is_(None),
        )
        .values(revoked_at=get_current_timestamp())
    )
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    return response


# --8<-- [end:reset]
