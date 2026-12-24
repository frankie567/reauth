import datetime
import logging
import pathlib
import typing

import segno
import sqlalchemy
import sqlalchemy.exc
from fastapi import Depends, FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reauth.authentication_session import (
    AuthenticationSession,
    ExpiredSessionException,
    InvalidSessionTokenException,
    PolicyChangedException,
    UnavailableFactorException,
)
from reauth.factors.backup_codes import BackupCodesException
from reauth.factors.password import (
    InvalidPasswordException,
    NotEnrolledPasswordException,
)
from reauth.factors.totp import (
    AlreadyEnabledTOTPException,
    AlreadyEnrolledTOTPException,
    InvalidTOTPCodeException,
    NotEnrolledTOTPException,
    TOTPException,
)
from reauth.logging import configure_logger

from auth import (
    ACCESS_COOKIE,
    AUTH_COOKIE,
    AuthenticationSessions,
    BackupCodesFactor,
    CurrentUser,
    IdentitySessions,
    PasswordFactor,
    TOTPFactor,
    require_same_origin,
    set_session_cookie,
)
from database import Connection, lifespan, users
from exceptions import SignInRequired
from forms import CodeForm, CredentialsForm, SignInForm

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


# --8<-- [start:restart]
@app.exception_handler(ExpiredSessionException)
@app.exception_handler(InvalidSessionTokenException)
@app.exception_handler(PolicyChangedException)
@app.exception_handler(UnavailableFactorException)
async def restart_sign_in(request: Request, error: Exception):
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(AUTH_COOKIE)
    return response


# --8<-- [end:restart]


@app.exception_handler(RequestValidationError)
async def invalid_form(request: Request, error: RequestValidationError):
    if request.url.path not in {"/sign-in", "/sign-up"}:
        return RedirectResponse(
            "/sign-in" if request.url.path.startswith("/sign-in/") else "/",
            status_code=303,
        )
    template = "sign_up.html" if request.url.path == "/sign-up" else "sign_in.html"
    return templates.TemplateResponse(
        request,
        template,
        {"error": "Enter a valid email and a password of 1–1024 characters."},
        status_code=422,
    )


@app.get("/sign-up")
async def sign_up_form(request: Request):
    return templates.TemplateResponse(request, "sign_up.html")


@app.post("/sign-up", dependencies=[Depends(require_same_origin)])
async def sign_up(
    request: Request,
    connection: Connection,
    password_factor: PasswordFactor,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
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
    enrollment = await password_factor.enroll(
        result.inserted_primary_key[0], form.password
    )
    token, _ = await authentication_sessions.start(remember_me=False)
    session = await authentication_sessions.advance(
        token, enrollment.identity_id, password_factor
    )
    return await finish_sign_in(
        token, session, authentication_sessions, identity_sessions
    )


@app.get("/sign-in")
async def sign_in_form(request: Request):
    return templates.TemplateResponse(request, "sign_in.html")


# --8<-- [start:password]
@app.post("/sign-in", dependencies=[Depends(require_same_origin)])
async def sign_in(
    request: Request,
    connection: Connection,
    password_factor: PasswordFactor,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
    form: typing.Annotated[SignInForm, Form()],
):
    token, _ = await authentication_sessions.start(remember_me=form.remember_me)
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
    session = await authentication_sessions.advance(
        token, enrollment.identity_id, password_factor
    )
    if session.pending_factors is None:
        return await finish_sign_in(
            token, session, authentication_sessions, identity_sessions
        )

    response = templates.TemplateResponse(
        request, "verify.html", {"pending": session.pending_factors}
    )
    set_session_cookie(response, AUTH_COOKIE, token, session.expires_at)
    return response


# --8<-- [end:password]


# --8<-- [start:sign-in-totp]
@app.post("/sign-in/totp", dependencies=[Depends(require_same_origin)])
async def sign_in_totp(
    request: Request,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
    totp: TOTPFactor,
    form: typing.Annotated[CodeForm, Form()],
):
    token = request.cookies.get(AUTH_COOKIE, "")
    session = await authentication_sessions.validate(token)
    pending = session.pending_factors
    if not pending or totp.identifier not in pending:
        raise UnavailableFactorException()

    try:
        enrollment = await totp.verify(session.identity_id, form.code)
    except TOTPException:
        return templates.TemplateResponse(
            request,
            "verify.html",
            {
                "pending": pending,
                "error": "Invalid or already used authenticator code.",
            },
            status_code=401,
        )
    session = await authentication_sessions.advance(token, enrollment.identity_id, totp)
    return await finish_sign_in(
        token, session, authentication_sessions, identity_sessions
    )


# --8<-- [end:sign-in-totp]


# --8<-- [start:sign-in-backup-code]
@app.post("/sign-in/backup-code", dependencies=[Depends(require_same_origin)])
async def sign_in_backup_code(
    request: Request,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
    backup_codes: BackupCodesFactor,
    form: typing.Annotated[CodeForm, Form()],
):
    token = request.cookies.get(AUTH_COOKIE, "")
    session = await authentication_sessions.validate(token)
    pending = session.pending_factors
    if not pending or backup_codes.identifier not in pending:
        raise UnavailableFactorException()

    try:
        enrollment = await backup_codes.verify(session.identity_id, form.code)
    except BackupCodesException:
        return templates.TemplateResponse(
            request,
            "verify.html",
            {
                "pending": pending,
                "backup_error": "Invalid or already used backup code.",
            },
            status_code=401,
        )
    session = await authentication_sessions.advance(
        token, enrollment.identity_id, backup_codes
    )
    return await finish_sign_in(
        token, session, authentication_sessions, identity_sessions
    )


# --8<-- [end:sign-in-backup-code]


# --8<-- [start:finish]
async def finish_sign_in(
    token: str,
    session: AuthenticationSession,
    authentication_sessions: AuthenticationSessions,
    identity_sessions: IdentitySessions,
):
    identity_id, verified_factors = await authentication_sessions.complete(token)
    access_token, _, identity_session = await identity_sessions.issue(
        identity_id,
        verified_factors=verified_factors,
        lifetime=datetime.timedelta(days=30)
        if session.context["remember_me"]
        else None,
    )
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(AUTH_COOKIE)
    set_session_cookie(
        response, ACCESS_COOKIE, access_token, identity_session.expires_at
    )
    return response


# --8<-- [end:finish]


# --8<-- [start:account]
async def render_account(
    request: Request,
    user: CurrentUser,
    totp: TOTPFactor,
    backup_codes: BackupCodesFactor,
    *,
    error: str | None = None,
):
    enabled = await totp.get_enrollment(user.id) is not None
    backup = await backup_codes.get_enrollment(user.id)
    remaining = len(backup.codes) - len(backup.used_codes) if backup else None
    return templates.TemplateResponse(
        request,
        "account.html",
        {"user": user, "enabled": enabled, "remaining": remaining, "error": error},
        status_code=401 if error else 200,
    )


@app.get("/")
async def account(
    request: Request,
    user: CurrentUser,
    totp: TOTPFactor,
    backup_codes: BackupCodesFactor,
):
    return await render_account(request, user, totp, backup_codes)


# --8<-- [end:account]


# --8<-- [start:enroll]
@app.post("/totp/enroll", dependencies=[Depends(require_same_origin)])
async def enroll_totp(
    request: Request,
    user: CurrentUser,
    password_factor: PasswordFactor,
    totp: TOTPFactor,
    backup_codes: BackupCodesFactor,
    password: typing.Annotated[str, Form(min_length=1, max_length=1024)],
):
    try:
        await password_factor.verify(user.id, password)
        enrollment = await totp.enroll(user.id)
    except InvalidPasswordException, NotEnrolledPasswordException:
        return await render_account(
            request, user, totp, backup_codes, error="Invalid password."
        )
    except AlreadyEnrolledTOTPException:
        return RedirectResponse("/", status_code=303)

    uri = enrollment.get_provisioning_uri(user.email, issuer_name="Reauth")
    return templates.TemplateResponse(
        request,
        "enroll.html",
        {"qr": segno.make_qr(uri).png_data_uri(scale=5), "secret": enrollment.secret},
    )


@app.post("/totp/enable", dependencies=[Depends(require_same_origin)])
async def enable_totp(
    request: Request,
    user: CurrentUser,
    totp: TOTPFactor,
    form: typing.Annotated[CodeForm, Form()],
):
    try:
        await totp.enable(user.id, form.code)
    except InvalidTOTPCodeException:
        return templates.TemplateResponse(
            request,
            "enroll.html",
            {"error": "Invalid code. Try again."},
            status_code=401,
        )
    except AlreadyEnabledTOTPException, NotEnrolledTOTPException:
        pass
    return RedirectResponse("/", status_code=303)


# --8<-- [end:enroll]


# --8<-- [start:backup]
@app.post("/backup-codes", dependencies=[Depends(require_same_origin)])
async def generate_backup_codes(
    request: Request,
    user: CurrentUser,
    totp: TOTPFactor,
    backup_codes: BackupCodesFactor,
    form: typing.Annotated[CodeForm, Form()],
):
    try:
        await totp.verify(user.id, form.code)
    except TOTPException:
        return templates.TemplateResponse(
            request,
            "backup_codes.html",
            {"error": "Enter a new code from your authenticator app."},
            status_code=401,
        )
    codes, _ = await backup_codes.enroll(user.id)
    return templates.TemplateResponse(request, "backup_codes.html", {"codes": codes})


# --8<-- [end:backup]


@app.post("/sign-out", dependencies=[Depends(require_same_origin)])
async def sign_out(request: Request, identity_sessions: IdentitySessions):
    if token := request.cookies.get(ACCESS_COOKIE):
        await identity_sessions.revoke(token)
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    response.delete_cookie(AUTH_COOKIE)
    return response
