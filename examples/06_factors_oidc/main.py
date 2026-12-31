import logging
import os
import pathlib
import secrets
import typing

import httpx
import pydantic
import sqlalchemy
import sqlalchemy.exc
from fastapi import Depends, FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reauth.factors.oauth2.base import OAuth2Exception
from reauth.factors.oauth2.state import OAuth2StateException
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
    OptionalProvider,
    PasswordFactor,
    Provider,
    provider_configured,
    require_same_origin,
    set_session_cookie,
)
from database import Connection, User, lifespan, users
from exceptions import SignInRequired
from forms import CredentialsForm, Email

configure_logger(level=logging.INFO)

app = FastAPI(lifespan=lifespan)
app.mount(
    "/static",
    StaticFiles(directory=pathlib.Path(__file__).parent / "static"),
    name="static",
)
templates = Jinja2Templates(directory=pathlib.Path(__file__).parent / "templates")
email_adapter = pydantic.TypeAdapter(Email)
EMAIL_CONFLICT = "This email is already in use. Sign in with your original method."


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


def sign_in_page(request: Request, error: str | None = None, status_code: int = 200):
    return templates.TemplateResponse(
        request,
        "sign_in.html",
        {"error": error, "unavailable": not provider_configured()},
        status_code=status_code,
    )


@app.get("/sign-in")
async def sign_in(request: Request):
    if request.query_params.get("conflict"):
        return sign_in_page(
            request,
            f"{EMAIL_CONFLICT} You can link a provider from your account page.",
            409,
        )
    return sign_in_page(request)


def callback_redirect(location: str, *, clear_state: bool = True) -> RedirectResponse:
    response = RedirectResponse(
        location, status_code=303, headers={"Referrer-Policy": "no-referrer"}
    )
    if clear_state:
        response.delete_cookie("oauth_state")
    return response


def account_page(
    request: Request, user: User, *, linked: bool, error: str | None = None
):
    return templates.TemplateResponse(
        request,
        "account.html",
        {
            "user": user,
            "linked": linked,
            "configured": provider_configured(),
            "error": error,
        },
        status_code=401 if error else 200,
    )


@app.exception_handler(RequestValidationError)
async def invalid_form(request: Request, error: RequestValidationError):
    if request.url.path == "/callback":
        return callback_redirect("/sign-in?failed=1", clear_state=False)
    message = "Enter a valid email and a password of 1–1024 characters."
    if request.url.path == "/sign-up":
        return templates.TemplateResponse(
            request, "sign_up.html", {"error": message}, status_code=422
        )
    return sign_in_page(request, message, 422)


# --8<-- [start:create-user]
async def create_user(connection: Connection, email: str) -> int | None:
    try:
        async with connection.begin_nested():
            result = await connection.execute(users.insert().values(email=email))
    except sqlalchemy.exc.IntegrityError:
        query = sqlalchemy.select(users.c.id).where(users.c.email == email)
        if await connection.scalar(query) is None:
            raise
        return None
    assert result.inserted_primary_key is not None
    return result.inserted_primary_key[0]


# --8<-- [end:create-user]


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
    user_id = await create_user(connection, form.email)
    if user_id is None:
        return templates.TemplateResponse(
            request,
            "sign_up.html",
            {"error": EMAIL_CONFLICT},
            status_code=409,
        )
    await password_factor.enroll(user_id, form.password)
    return RedirectResponse("/sign-in", status_code=303)


# --8<-- [start:session]
async def finish_sign_in(
    user_id: int,
    factor: PasswordFactor | Provider,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
) -> RedirectResponse:
    token, _ = await authentication_sessions.start()
    await authentication_sessions.advance(token, user_id, factor)
    identity_id, factors = await authentication_sessions.complete(token)
    access, _, session = await identity_sessions.issue(
        identity_id, verified_factors=factors
    )
    response = RedirectResponse("/", status_code=303)
    set_session_cookie(response, access, session)
    return response


# --8<-- [end:session]


# --8<-- [start:password]
@app.post("/sign-in/password", dependencies=[Depends(require_same_origin)])
async def sign_in_with_password(
    request: Request,
    connection: Connection,
    password_factor: PasswordFactor,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
    form: typing.Annotated[CredentialsForm, Form()],
):
    user_id = await connection.scalar(
        sqlalchemy.select(users.c.id).where(users.c.email == form.email)
    )
    try:
        enrollment = await password_factor.verify(user_id, form.password)
    except InvalidPasswordException, NotEnrolledPasswordException:
        return sign_in_page(request, "Invalid email or password.", 401)
    return await finish_sign_in(
        enrollment.identity_id,
        password_factor,
        authentication_sessions,
        identity_sessions,
    )


# --8<-- [end:password]


# --8<-- [start:redirect]
@app.post("/sign-in", dependencies=[Depends(require_same_origin)])
async def sign_in_with_oidc(
    request: Request, connection: Connection, provider: Provider
):
    return await redirect_to_provider(request, connection, provider)


async def redirect_to_provider(
    request: Request,
    connection: Connection,
    provider: Provider,
    user: User | None = None,
):
    try:
        url, state, _ = await provider.start(
            redirect_uri=f"{os.environ['APP_ORIGIN']}/callback",
            scope=["openid"] if user else ["openid", "email"],
            nonce=secrets.token_urlsafe(),
            code_challenge_method="S256",
            identity_id=user.id if user else None,
            session_id=user.session_id if user else None,
            extra={"prompt": "select_account"} if user else None,
        )
    except OAuth2Exception, httpx.HTTPError:
        await connection.rollback()
        return sign_in_page(request, "Provider unavailable. Try again.", 503)
    response = RedirectResponse(url, status_code=303)
    response.set_cookie(
        "oauth_state",
        state,
        max_age=600,
        httponly=True,
        secure=os.environ.get("COOKIE_SECURE", "true") == "true",
        samesite="lax",
    )
    return response


# --8<-- [end:redirect]


# --8<-- [start:link]
@app.post("/link", dependencies=[Depends(require_same_origin)])
async def link_oidc(
    request: Request,
    connection: Connection,
    user: CurrentUser,
    password_factor: PasswordFactor,
    provider: Provider,
    password: typing.Annotated[str, Form(min_length=1, max_length=1024)],
):
    if await provider.get_enrollment(user.id):
        return RedirectResponse("/", status_code=303)
    try:
        await password_factor.verify(user.id, password)
    except InvalidPasswordException, NotEnrolledPasswordException:
        return account_page(request, user, linked=False, error="Invalid password.")
    return await redirect_to_provider(request, connection, provider, user)


# --8<-- [end:link]


# --8<-- [start:callback]
@app.get("/callback")
async def callback(
    request: Request,
    connection: Connection,
    provider: Provider,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
    state: str,
    code: str | None = None,
    error: str | None = None,
):
    try:
        enrollment, account, attempt = await provider.callback(
            state=state,
            expected_state=request.cookies.get("oauth_state"),
            code=code,
            error="access_denied" if error is not None else None,
        )
    except OAuth2Exception, OAuth2StateException, httpx.HTTPError:
        return callback_redirect("/sign-in?failed=1", clear_state=False)

    if attempt.identity_id is not None:
        return callback_redirect("/")

    if enrollment is None:
        assert account is not None
        try:
            address = await provider.get_email(account)
            if address is None or address.verified is not True:
                return callback_redirect("/sign-in?failed=1")
            email = email_adapter.validate_python(address.email)
        except OAuth2Exception, httpx.HTTPError, pydantic.ValidationError:
            return callback_redirect("/sign-in?failed=1")
        user_id = await create_user(connection, email)
        if user_id is None:
            return callback_redirect("/sign-in?conflict=1")
        enrollment = await provider.enroll(user_id, account)

    response = await finish_sign_in(
        enrollment.identity_id, provider, authentication_sessions, identity_sessions
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.delete_cookie("oauth_state")
    return response


# --8<-- [end:callback]


@app.get("/")
async def account(request: Request, user: CurrentUser, provider: OptionalProvider):
    linked = provider is not None and await provider.get_enrollment(user.id) is not None
    return account_page(request, user, linked=linked)


@app.post("/sign-out", dependencies=[Depends(require_same_origin)])
async def sign_out(request: Request, identity_sessions: IdentitySessions):
    if token := request.cookies.get(ACCESS_COOKIE):
        await identity_sessions.revoke(token)
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    return response
