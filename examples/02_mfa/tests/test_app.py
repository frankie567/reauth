import base64
import collections.abc
import json
import pathlib
import re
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
    response = client.post("/sign-up", data=CREDENTIALS)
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
    assert client.post("/backup-codes", data={"code": "123456"}).status_code == 401
    assert client.post("/totp/enroll", data={"password": "wrong"}).status_code == 401
    setup = client.post("/totp/enroll", data={"password": CREDENTIALS["password"]})
    assert setup.headers["cache-control"] == "no-store"
    assert "data:image/png;base64," in setup.text
    with sqlite3.connect(database) as connection:
        secret, enabled = connection.execute(
            "SELECT secret, enabled FROM totp_enrollments"
        ).fetchone()
    assert secret in setup.text and not enabled
    assert client.post("/totp/enable", data={"code": "bad"}).status_code == 401
    client.post("/sign-out")
    assert client.post("/sign-in", data=CREDENTIALS).headers["location"] == "/"
    code = app_code(secret)
    assert client.post("/totp/enable", data={"code": code}).headers["location"] == "/"
    home = client.get("/").text
    assert "Generate backup codes" in home and secret not in home
    assert client.post("/backup-codes", data={"code": code}).status_code == 401
    client.post("/sign-out")
    assert "Verify your sign-in" in client.post("/sign-in", data=CREDENTIALS).text
    assert client.post("/sign-in/totp", data={"code": code}).status_code == 401
    assert ACCESS_COOKIE not in client.cookies


def test_password_then_totp(enrolled: TestClient, database: pathlib.Path) -> None:
    response = enrolled.post("/sign-in", data={**CREDENTIALS, "remember_me": "true"})
    assert 'action="/sign-in/totp"' in response.text
    assert 'action="/sign-in/backup-code"' not in response.text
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


def test_backup_codes(
    client: TestClient, database: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    client.post("/sign-in", data=CREDENTIALS)
    setup = client.post("/totp/enroll", data={"password": CREDENTIALS["password"]})
    (secret,) = re.findall(r"<code>([A-Z2-7]+)</code>", setup.text)
    client.post("/totp/enable", data={"code": app_code(secret, -30)})
    first = client.post("/backup-codes", data={"code": app_code(secret)})
    (old, *_) = re.findall(r"<code>([A-Z2-9]+)</code>", first.text)
    response = client.post("/backup-codes", data={"code": app_code(secret, 30)})
    assert response.headers["cache-control"] == "no-store"
    codes = re.findall(r"<code>([A-Z2-9]+)</code>", response.text)
    assert len(codes) == 10
    assert codes[0] not in client.get("/").text
    with sqlite3.connect(database) as connection:
        (stored,) = connection.execute(
            "SELECT codes FROM backup_codes_enrollments"
        ).fetchone()
        assert all(code not in stored for code in codes)
    client.post("/sign-out")
    response = client.post("/sign-in", data=CREDENTIALS)
    assert 'action="/sign-in/totp"' in response.text
    assert 'action="/sign-in/backup-code"' in response.text
    assert 'name="factor"' not in response.text
    assert client.post("/sign-in/totp", data={"code": codes[0]}).status_code == 401
    response = client.post("/sign-in/backup-code", data={"code": old})
    assert response.status_code == 401
    assert "<details open>" in response.text
    response = client.post("/sign-in/backup-code", data={"code": codes[0]})
    assert response.headers["location"] == "/"
    home = client.get("/").text
    assert "password → backup_codes" in home and "9 backup codes left" in home
    response = client.post("/totp/enroll", data={"password": "wrong"})
    assert response.status_code == 401
    assert "Invalid password." in response.text
    assert "9 backup codes left" in response.text
    assert "Set up TOTP" not in response.text
    client.post("/sign-out")
    client.post("/sign-in", data=CREDENTIALS)
    assert (
        client.post("/sign-in/backup-code", data={"code": codes[0]}).status_code == 401
    )
    assert ACCESS_COOKIE not in client.cookies


@pytest.mark.parametrize("reason", ["expired", "unavailable", "changed"])
def test_restart_sign_in(
    enrolled: TestClient,
    database: pathlib.Path,
    reason: str,
) -> None:
    enrolled.post("/sign-in", data=CREDENTIALS)
    with sqlite3.connect(database) as connection:
        if reason == "changed":
            connection.execute("DELETE FROM totp_enrollments")
        elif reason == "expired":
            connection.execute("UPDATE authentication_sessions SET expires_at = 0")
    path = "/sign-in/backup-code" if reason == "unavailable" else "/sign-in/totp"
    assert (
        enrolled.post(path, data={"code": app_code()}).headers["location"] == "/sign-in"
    )
    assert not enrolled.cookies
    with sqlite3.connect(database) as connection:
        if reason == "changed":
            assert (
                connection.execute("SELECT 1 FROM authentication_sessions").fetchone()
                is None
            )
        assert connection.execute("SELECT 1 FROM identity_sessions").fetchone() is None


@pytest.mark.parametrize(
    "path",
    [
        "/totp/enroll",
        "/totp/enable",
        "/backup-codes",
        "/sign-in/totp",
        "/sign-in/backup-code",
    ],
)
def test_protected_forms(client: TestClient, path: str) -> None:
    data = {"code": "123456", "password": "password"}
    assert (
        client.post(
            path, data=data, headers={"origin": "https://other.example"}
        ).status_code
        == 403
    )
    assert client.post(path, data=data).headers["location"] == "/sign-in"
