import base64
import collections.abc
import json
import pathlib
import sqlite3
import time

import pytest
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi.testclient import TestClient
from reauth.factors.password.pwdlib import PwdlibPasswordHash

from auth import ACCESS_COOKIE, AUTH_COOKIE
from main import app

ORIGIN = "https://testserver.local"
CREDENTIALS = {"email": "reauth@example.com", "password": "example-password"}
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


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
    with TestClient(
        app, base_url=ORIGIN, headers={"origin": ORIGIN}, follow_redirects=False
    ) as client:
        with sqlite3.connect(database) as connection:
            connection.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (
                    CREDENTIALS["email"],
                    PwdlibPasswordHash().hash(CREDENTIALS["password"]),
                ),
            )
        yield client


@pytest.fixture
def enrolled(client: TestClient, database: pathlib.Path) -> TestClient:
    with sqlite3.connect(database) as connection:
        connection.execute(
            """INSERT INTO totp_enrollments
               (identity_id, enabled, secret, algorithm, code_length, time_step)
               VALUES (1, 1, ?, 'sha256', 6, 30)""",
            (SECRET,),
        )
    return client


def app_code(secret: str = SECRET, offset: int = 0) -> str:
    generator = TOTP(base64.b32decode(secret), 6, SHA256(), 30)
    return generator.generate(int(time.time()) + offset).decode()


def test_sign_up_opens_account(client: TestClient, database: pathlib.Path) -> None:
    with sqlite3.connect(database) as connection:
        connection.execute("DELETE FROM users")
    response = client.post("/sign-up", data={**CREDENTIALS, "password": "p" * 1024})
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert list(client.cookies) == [ACCESS_COOKIE]
    home = client.get("/")
    assert home.status_code == 200
    assert "Signed in as reauth@example.com" in home.text
    assert "<code>password</code>" in home.text
    assert "Set up TOTP" in home.text


def test_duplicate_sign_up_does_not_sign_in(enrolled: TestClient) -> None:
    assert enrolled.post("/sign-up", data=CREDENTIALS).status_code == 409
    assert not enrolled.cookies


def test_enable_totp(client: TestClient, database: pathlib.Path) -> None:
    assert client.post("/sign-in", data=CREDENTIALS).headers["location"] == "/"
    assert "Set up TOTP" in client.get("/").text
    assert (
        client.post(
            "/totp/remove", data={"password": CREDENTIALS["password"], "code": "123456"}
        ).status_code
        == 401
    )
    assert client.post("/totp/enroll", data={"password": "wrong"}).status_code == 401
    setup = client.post("/totp/enroll", data={"password": CREDENTIALS["password"]})
    assert setup.headers["cache-control"] == "no-store"
    assert "data:image/png;base64," in setup.text
    with sqlite3.connect(database) as connection:
        secret, enabled = connection.execute(
            "SELECT secret, enabled FROM totp_enrollments"
        ).fetchone()
    assert secret in setup.text and not enabled
    retry = client.post("/totp/enable", data={"code": "bad"})
    assert retry.status_code == 401
    assert secret not in retry.text and "data:image/png" not in retry.text
    client.post("/sign-out")
    assert client.post("/sign-in", data=CREDENTIALS).headers["location"] == "/"
    code = app_code(secret)
    assert client.post("/totp/enable", data={"code": code}).headers["location"] == "/"
    home = client.get("/").text
    assert "Remove authenticator" in home and secret not in home
    assert (
        client.post(
            "/totp/remove", data={"password": CREDENTIALS["password"], "code": code}
        ).status_code
        == 401
    )
    client.post("/sign-out")
    assert "Verify your sign-in" in client.post("/sign-in", data=CREDENTIALS).text
    assert client.post("/sign-in/totp", data={"code": code}).status_code == 401
    assert ACCESS_COOKIE not in client.cookies


def test_password_then_totp(enrolled: TestClient, database: pathlib.Path) -> None:
    response = enrolled.post("/sign-in", data={**CREDENTIALS, "remember_me": "true"})
    assert 'action="/sign-in/totp"' in response.text
    assert list(enrolled.cookies) == [AUTH_COOKIE]
    assert "HttpOnly" in response.headers["set-cookie"]
    assert enrolled.get("/").headers["location"] == "/sign-in"
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT 1 FROM identity_sessions").fetchone() is None
    assert enrolled.post("/sign-in/totp", data={"code": "bad"}).status_code == 401
    response = enrolled.post("/sign-in/totp", data={"code": app_code()})
    assert response.headers["location"] == "/"
    assert list(enrolled.cookies) == [ACCESS_COOKIE]
    assert "password → totp" in enrolled.get("/").text
    with sqlite3.connect(database) as connection:
        assert (
            connection.execute("SELECT 1 FROM authentication_sessions").fetchone()
            is None
        )
        factors, expires = connection.execute(
            "SELECT verified_factors, expires_at FROM identity_sessions"
        ).fetchone()
        assert json.loads(factors) == ["password", "totp"]
        assert abs(expires - time.time() - 30 * 86400) < 10


def test_remove_totp(client: TestClient, database: pathlib.Path) -> None:
    client.post("/sign-in", data=CREDENTIALS)
    with sqlite3.connect(database) as db:
        db.execute(
            """INSERT INTO totp_enrollments
               (identity_id, enabled, secret, algorithm, code_length, time_step)
               VALUES (1, 1, ?, 'sha256', 6, 30)""",
            (SECRET,),
        )
    assert (
        client.post(
            "/totp/remove", data={"password": CREDENTIALS["password"], "code": "bad"}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/totp/remove", data={"password": "wrong", "code": app_code()}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/totp/remove",
            data={"password": CREDENTIALS["password"], "code": app_code()},
        ).status_code
        == 303
    )
    assert "Set up TOTP" in client.get("/").text
