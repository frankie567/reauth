import datetime
import logging
import pathlib
import typing

import sqlalchemy
import sqlalchemy.exc
from fastapi import Depends, FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reauth.factors.password import (
    InvalidPasswordException,
    NotEnrolledPasswordException,
)
from reauth.logging import configure_logger

from auth import (
    ACCESS_COOKIE,
    AuthenticationSessions,
    CurrentUser,
    IdentitySessions,
    PasswordFactor,
    require_same_origin,
    set_session_cookie,
)
from database import Connection, lifespan, users
from exceptions import SignInRequired
from forms import CredentialsForm, SignInForm

# --8<-- [start:logging]
configure_logger(level=logging.INFO)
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
