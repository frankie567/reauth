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
from reauth.authentication_session import AuthenticationSessionException
from reauth.factors.email_otp import EmailOTPException
from reauth.logging import configure_logger

from auth import (
    ACCESS_COOKIE,
    AUTH_COOKIE,
    AuthenticationSessions,
    CurrentUser,
    EmailOTP,
    IdentitySessions,
    require_same_origin,
    set_session_cookie,
)
from database import Connection, lifespan, users
from exceptions import SignInRequired
from forms import CodeForm, EmailForm
from notifications.email import send_email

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


@app.exception_handler(RequestValidationError)
async def invalid_form(request: Request, error: RequestValidationError):
    return templates.TemplateResponse(
        request,
        "sign_in.html",
        {"error": "Check your details and request another code."},
        status_code=422,
    )


# --8<-- [start:send]
@app.post("/sign-in", dependencies=[Depends(require_same_origin)])
async def send_code(
    request: Request,
    connection: Connection,
    sessions: AuthenticationSessions,
    email_factor: EmailOTP,
    form: typing.Annotated[EmailForm, Form()],
    background: BackgroundTasks,
):
    token, session = await sessions.start(attempts=0)
    user_id = await connection.scalar(
        sqlalchemy.select(users.c.id).where(users.c.email == form.email)
    )
    code, _ = await email_factor.create(form.email, session.id, identity_id=user_id)
    background.add_task(
        send_email,
        form.email,
        "Your Reauth sign-in code",
        f"Your code is {code}. It expires in 10 minutes. If you didn't request it, ignore this email.",
    )
    response = templates.TemplateResponse(request, "verify.html")
    response.set_cookie(
        AUTH_COOKIE,
        token,
        httponly=True,
        samesite="lax",
        secure=os.getenv("COOKIE_SECURE", "true") == "true",
        max_age=600,
    )
    return response


# --8<-- [end:send]


# --8<-- [start:verify]
@app.post("/verify", dependencies=[Depends(require_same_origin)])
async def verify(
    request: Request,
    connection: Connection,
    sessions: AuthenticationSessions,
    email_factor: EmailOTP,
    identities: IdentitySessions,
    form: typing.Annotated[CodeForm, Form()],
):
    token = request.cookies.get(AUTH_COOKIE, "")
    try:
        session = await sessions.validate(token)
    except AuthenticationSessionException:
        return RedirectResponse("/sign-in", status_code=303)
    try:
        user_id, email = await email_factor.consume(form.code.upper(), session.id)
    except EmailOTPException:
        session.context["attempts"] += 1
        if session.context["attempts"] >= 5:
            await email_factor.delete_by_authentication_session_id(session.id)
            await sessions.delete(session)
            return RedirectResponse("/sign-in", status_code=303)
        await sessions.update(session)
        return templates.TemplateResponse(
            request,
            "verify.html",
            {"error": "Invalid or expired code."},
            status_code=401,
        )

    if user_id is None:
        try:
            async with connection.begin_nested():
                result = await connection.execute(users.insert().values(email=email))
        except sqlalchemy.exc.IntegrityError:
            await sessions.delete(session)
            response = templates.TemplateResponse(
                request,
                "sign_in.html",
                {"error": "Account already created. Request a new code."},
                status_code=409,
            )
            response.delete_cookie(AUTH_COOKIE)
            return response
        assert result.inserted_primary_key is not None
        user_id = result.inserted_primary_key[0]
    await sessions.advance(token, user_id, email_factor)
    identity_id, factors = await sessions.complete(token)
    access, _, identity = await identities.issue(identity_id, verified_factors=factors)
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(AUTH_COOKIE)
    set_session_cookie(response, access, identity)
    return response


# --8<-- [end:verify]


@app.get("/", response_class=HTMLResponse)
async def account(user: CurrentUser):
    return templates.get_template("account.html").render(user=user)


@app.post("/sign-out", dependencies=[Depends(require_same_origin)])
async def sign_out(request: Request, identity_sessions: IdentitySessions):
    if token := request.cookies.get(ACCESS_COOKIE):
        await identity_sessions.revoke(token)
    response = RedirectResponse("/sign-in", status_code=303)
    response.delete_cookie(ACCESS_COOKIE)
    return response
