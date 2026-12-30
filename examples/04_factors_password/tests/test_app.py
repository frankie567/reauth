import collections.abc
import json
import pathlib
import sqlite3
import urllib.parse
from unittest.mock import AsyncMock

import httpx2
import pytest
from fastapi.testclient import TestClient
from reauth.factors.password.pwdlib import PwdlibPasswordHash

from auth import ACCESS_COOKIE
from main import app

ORIGIN = "https://testserver.local"


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    monkeypatch.setenv("TOKEN_KEY", "ab" * 32)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("RESEND_API_KEY", "test")
    monkeypatch.setenv("EMAIL_FROM", "reauth@example.com")
    return path


@pytest.fixture
def client(database: pathlib.Path) -> collections.abc.Iterator[TestClient]:
    with TestClient(app, base_url=ORIGIN) as client:
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                ("reauth@example.com", PwdlibPasswordHash().hash("example-password")),
            )
        yield client


def sign_in(
    client: TestClient, remember: bool = True, password: str = "example-password"
) -> httpx2.Response:
    return client.post(
        "/sign-in",
        headers={"origin": ORIGIN},
        data={
            "email": "reauth@example.com",
            "password": password,
            "remember_me": str(remember).lower(),
        },
        follow_redirects=False,
    )


def test_sign_in_and_sign_out(client: TestClient, database: pathlib.Path) -> None:
    assert client.get("/sign-in").status_code == 200
    response = sign_in(client)
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert response.headers["cache-control"] == "no-store"
    for cookie in response.headers.get_list("set-cookie"):
        assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=lax" in cookie
    access = client.cookies[ACCESS_COOKIE]
    with sqlite3.connect(database) as connection:
        assert (
            connection.execute("SELECT 1 FROM authentication_sessions").fetchone()
            is None
        )
        (verified_factors,) = connection.execute(
            "SELECT verified_factors FROM identity_sessions"
        ).fetchone()
        assert json.loads(verified_factors) == ["password"]
    assert "Hello, reauth@example.com!" in client.get("/").text
    response = client.post(
        "/sign-out", headers={"origin": ORIGIN}, follow_redirects=False
    )
    assert response.status_code == 303
    assert not client.cookies
    client.cookies.set(ACCESS_COOKIE, access)
    assert client.get("/", follow_redirects=False).headers["location"] == "/sign-in"


def test_reset_password(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    messages: list[str] = []

    async def deliver(email: str, subject: str, text: str) -> None:
        assert email == "reauth@example.com"
        messages.append(text)

    monkeypatch.setattr("main.send_email", deliver)
    headers = {"origin": ORIGIN}
    sign_in(client)
    old = client.cookies[ACCESS_COOKIE]
    response = client.post(
        "/forgot-password",
        data={"email": "reauth@example.com"},
        headers={**headers, "host": "other.example.com"},
    )
    assert "check your inbox" in response.text
    link = messages[0].splitlines()[1]
    assert link.startswith(ORIGIN + "/reset-password?token=")
    token = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)["token"][0]
    page = client.get(link)
    assert page.status_code == 200
    assert page.headers["referrer-policy"] == "origin"
    assert f'name="token" value="{token}"' in page.text
    data = {"token": token, "password": "replacement"}
    assert (
        client.post(
            "/reset-password", headers=headers, data=data, follow_redirects=False
        ).status_code
        == 303
    )
    client.cookies.set(ACCESS_COOKIE, old)
    assert client.get("/", follow_redirects=False).status_code == 303
    assert client.post("/reset-password", headers=headers, data=data).status_code == 400
    assert sign_in(client).status_code == 401
    assert sign_in(client, password="replacement").status_code == 303


@pytest.mark.parametrize("existing", [False, True])
def test_missing_password(
    client: TestClient,
    database: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    existing: bool,
) -> None:
    send_email = AsyncMock()
    monkeypatch.setattr("main.send_email", send_email)
    with sqlite3.connect(database) as db:
        if existing:
            db.execute("UPDATE users SET password_hash = NULL")
        else:
            db.execute("DELETE FROM users")
    response = client.post(
        "/forgot-password",
        headers={"origin": ORIGIN},
        data={"email": "reauth@example.com"},
    )
    assert "check your inbox" in response.text
    send_email.assert_not_awaited()
