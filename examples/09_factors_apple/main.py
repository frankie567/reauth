import logging
import os
import pathlib
import secrets
import typing

import httpx
from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from reauth.factors.oauth2.base import OAuth2Exception
from reauth.factors.oauth2.state import OAuth2StateException
from reauth.logging import configure_logger

from auth import (
    ACCESS_COOKIE,
    AuthenticationSessions,
    CurrentUser,
    IdentitySessions,
    Provider,
    provider_configured,
    require_same_origin,
    set_session_cookie,
)
from database import Connection, lifespan, users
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
    return templates.TemplateResponse(
        request, "sign_in.html", {"unavailable": not provider_configured()}
    )


# --8<-- [start:redirect]
@app.post("/sign-in", dependencies=[Depends(require_same_origin)])
async def redirect_to_provider(
    request: Request, connection: Connection, provider: Provider
):
    try:
        url, state, _ = await provider.start(
            redirect_uri=f"{os.environ['APP_ORIGIN']}/callback",
            scope=["openid", "email"],
            nonce=secrets.token_urlsafe(),
        )
    except OAuth2Exception, httpx.HTTPError:
        await connection.rollback()
        return templates.TemplateResponse(
            request,
            "sign_in.html",
            {"error": "Provider unavailable. Try again."},
            status_code=503,
        )
    response = RedirectResponse(url, status_code=303)
    response.set_cookie(
        "oauth_state", state, max_age=600, httponly=True, secure=True, samesite="lax"
    )
    return response


# --8<-- [end:redirect]


# --8<-- [start:callback]
@app.post("/callback")
async def apple_return(
    request: Request,
    state: typing.Annotated[str, Form()],
    code: typing.Annotated[str | None, Form()] = None,
    error: typing.Annotated[str | None, Form()] = None,
):
    return templates.TemplateResponse(
        request,
        "continue.html",
        {"state": state, "code": code, "error": error},
        headers={
            "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
            "Referrer-Policy": "same-origin",
        },
    )


@app.post("/callback/finish", dependencies=[Depends(require_same_origin)])
async def callback(
    request: Request,
    connection: Connection,
    provider: Provider,
    sessions: AuthenticationSessions,
    identities: IdentitySessions,
    state: typing.Annotated[str, Form()],
    code: typing.Annotated[str | None, Form()] = None,
    error: typing.Annotated[str | None, Form()] = None,
):
    try:
        enrollment, oauth_account, _ = await provider.callback(
            state=state,
            expected_state=request.cookies.get("oauth_state"),
            code=code,
            error="access_denied" if error is not None else None,
        )
    except OAuth2Exception, OAuth2StateException, httpx.HTTPError:
        return RedirectResponse(
            "/sign-in?failed=1",
            status_code=303,
            headers={"Referrer-Policy": "no-referrer"},
        )

    if enrollment is None:
        assert oauth_account is not None
        result = await connection.execute(users.insert().values())
        assert result.inserted_primary_key is not None
        enrollment = await provider.enroll(
            result.inserted_primary_key[0], oauth_account
        )

    # This app only needs the provider account ID after sign-in.
    enrollment.access_token = ""
    enrollment.refresh_token = None
    enrollment.id_token = None
    await provider.update(enrollment)
    token, _ = await sessions.start()
    await sessions.advance(token, enrollment.identity_id, provider)
    identity_id, factors = await sessions.complete(token)
    access, _, session = await identities.issue(identity_id, verified_factors=factors)
    response = RedirectResponse("/", status_code=303)
    response.headers["Referrer-Policy"] = "no-referrer"
    response.delete_cookie("oauth_state")
    set_session_cookie(response, access, session)
    return response


# --8<-- [end:callback]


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
