import collections.abc
import http.cookies
import json
import pathlib
import sqlite3
import time

import httpx2
import pytest
import sqlalchemy
import sqlalchemy.event
from fastapi import HTTPException
from fastapi.testclient import TestClient
from reauth.factors.password.pwdlib import PwdlibPasswordHash

from auth import ACCESS_COOKIE
from database import Connection, users
from main import app

ORIGIN = "https://testserver.local"


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    monkeypatch.setenv("TOKEN_KEY", "ab" * 32)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("COOKIE_SECURE", "true")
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


@pytest.mark.parametrize("data", [{"password": "wrong"}, {}])
def test_invalid_credentials(
    client: TestClient, database: pathlib.Path, data: dict[str, str]
) -> None:
    if not data:
        with sqlite3.connect(database) as connection:
            connection.execute("DELETE FROM users")
    response = sign_in(client, password=data.get("password", "example-password"))
    assert response.status_code == 401
    assert "Invalid email or password." in response.text
    assert not client.cookies
    with sqlite3.connect(database) as connection:
        assert (
            connection.execute("SELECT 1 FROM authentication_sessions").fetchone()
            is None
        )
        assert connection.execute("SELECT 1 FROM identity_sessions").fetchone() is None


@pytest.mark.parametrize("path", ["/sign-in", "/sign-up", "/sign-out"])
@pytest.mark.parametrize("origin", [None, "https://attacker.example"])
def test_form_origin_required(
    client: TestClient, path: str, origin: str | None
) -> None:
    assert (
        client.post(path, headers={"origin": origin} if origin else {}).status_code
        == 403
    )


@pytest.mark.parametrize(
    ("remember", "seconds"), [(False, 12 * 3600), (True, 30 * 86400)]
)
def test_session_lifetime(
    client: TestClient, database: pathlib.Path, remember: bool, seconds: int
) -> None:
    before = int(time.time())
    response = sign_in(client, remember=remember)
    after = int(time.time())
    assert list(client.cookies) == [ACCESS_COOKIE]
    (cookie,) = response.headers.get_list("set-cookie")
    with sqlite3.connect(database) as connection:
        expires_at, refresh_id = connection.execute(
            "SELECT expires_at, refresh_token_identifier FROM identity_sessions"
        ).fetchone()
        assert before + seconds <= expires_at <= after + seconds
        assert refresh_id is None
        assert "set-cookie" not in client.get("/").headers
        assert connection.execute(
            "SELECT expires_at FROM identity_sessions"
        ).fetchall() == [(expires_at,)]
        connection.execute("UPDATE identity_sessions SET expires_at = 0")
    max_age = int(http.cookies.SimpleCookie(cookie)[ACCESS_COOKIE]["max-age"])
    assert expires_at - after <= max_age <= expires_at - before
    assert client.get("/", follow_redirects=False).headers["location"] == "/sign-in"
    assert not client.cookies


def test_invalid_token(client: TestClient) -> None:
    client.cookies.set(ACCESS_COOKIE, "invalid", domain="testserver.local")
    assert client.get("/", follow_redirects=False).status_code == 303
    assert not client.cookies


def test_transaction_rollback(client: TestClient, database: pathlib.Path) -> None:
    async def failing_route(connection: Connection) -> None:
        await connection.execute(sqlalchemy.delete(users))
        raise HTTPException(status_code=400)

    app.add_api_route("/test-rollback", failing_route)
    try:
        assert client.get("/test-rollback").status_code == 400
        with sqlite3.connect(database) as connection:
            assert connection.execute("SELECT count(*) FROM users").fetchone()[0] == 1
    finally:
        app.router.routes.pop()


def test_sign_up(client: TestClient, database: pathlib.Path) -> None:
    with sqlite3.connect(database) as connection:
        connection.execute("DELETE FROM users")
    assert client.get("/sign-up").status_code == 200
    response = client.post(
        "/sign-up",
        headers={"origin": ORIGIN},
        data={"email": "REAUTH@example.com", "password": "new-password"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/sign-in"
    with sqlite3.connect(database) as connection:
        email, password_hash = connection.execute(
            "SELECT email, password_hash FROM users"
        ).fetchone()
    assert email == "reauth@example.com"
    assert password_hash != "new-password"
    assert PwdlibPasswordHash().verify("new-password", password_hash)
    assert sign_in(client, password="new-password").status_code == 303


def test_duplicate_sign_up(client: TestClient, database: pathlib.Path) -> None:
    response = client.post(
        "/sign-up",
        headers={"origin": ORIGIN},
        data={"email": "REAUTH@example.com", "password": "replacement"},
    )
    assert response.status_code == 409
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM users").fetchone()[0] == 1
    assert sign_in(client).status_code == 303


@pytest.mark.parametrize("path", ["/sign-up", "/sign-in"])
@pytest.mark.parametrize(
    "data",
    [
        {"email": "invalid", "password": "password"},
        {"email": "reauth@example.com", "password": ""},
        {"email": "reauth@example.com", "password": "x" * 1025},
    ],
)
def test_invalid_form(client: TestClient, path: str, data: dict[str, str]) -> None:
    response = client.post(path, headers={"origin": ORIGIN}, data=data)
    assert response.status_code == 422
    assert 'role="alert"' in response.text
    assert not client.cookies


def test_unchecked_remember_me(client: TestClient) -> None:
    response = client.post(
        "/sign-in",
        headers={"origin": ORIGIN},
        data={"email": "reauth@example.com", "password": "example-password"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    max_age = int(
        http.cookies.SimpleCookie(response.headers["set-cookie"])[ACCESS_COOKIE][
            "max-age"
        ]
    )
    assert 0 < max_age <= 12 * 3600


def test_missing_user_redirects_and_revokes(
    client: TestClient, database: pathlib.Path
) -> None:
    sign_in(client)
    with sqlite3.connect(database) as connection:
        connection.execute("DELETE FROM users")
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/sign-in"
    assert not client.cookies
    with sqlite3.connect(database) as connection:
        assert (
            connection.execute("SELECT revoked_at FROM identity_sessions").fetchone()[0]
            is not None
        )


def test_failed_commit_does_not_send_tokens(database: pathlib.Path) -> None:
    with TestClient(app, base_url=ORIGIN, raise_server_exceptions=False) as client:
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                ("reauth@example.com", PwdlibPasswordHash().hash("example-password")),
            )

        def fail_commit(connection: sqlalchemy.Connection) -> None:
            raise RuntimeError("Commit failed")

        sqlalchemy.event.listen(app.state.engine.sync_engine, "commit", fail_commit)
        try:
            response = sign_in(client)
            assert response.status_code == 500
            assert "set-cookie" not in response.headers
        finally:
            sqlalchemy.event.remove(app.state.engine.sync_engine, "commit", fail_commit)
