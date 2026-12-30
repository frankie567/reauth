import collections.abc
import pathlib
import sqlite3

import pytest
from fastapi.testclient import TestClient

from auth import ACCESS_COOKIE, AUTH_COOKIE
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
        client.headers["origin"] = ORIGIN
        yield client


@pytest.fixture
def codes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []

    async def capture(email: str, subject: str, text: str) -> None:
        assert email == "reauth@example.com"
        sent.append(text.split(" is ")[1].split(".")[0])

    monkeypatch.setattr("main.send_email", capture)
    return sent


@pytest.mark.parametrize("existing", [False, True])
def test_sign_in(
    client: TestClient, codes: list[str], database: pathlib.Path, existing: bool
) -> None:
    with sqlite3.connect(database) as db:
        if existing:
            db.execute("INSERT INTO users (email) VALUES ('reauth@example.com')")
            db.commit()
        assert (
            client.post("/sign-in", data={"email": "REAUTH@example.com"}).status_code
            == 200
        )
        assert db.execute("SELECT COUNT(*) FROM users").fetchone() == (int(existing),)
        cookie = client.cookies[AUTH_COOKIE]
        assert (
            "Hello, reauth@example.com!"
            in client.post("/verify", data={"code": codes[0].lower()}).text
        )
        assert db.execute("SELECT COUNT(*) FROM users").fetchone() == (1,)
        assert db.execute("SELECT id FROM email_otps").fetchone() is None
        client.cookies.clear()
        client.cookies.set(AUTH_COOKIE, cookie)
        assert (
            client.post(
                "/verify", data={"code": codes[0]}, follow_redirects=False
            ).headers["location"]
            == "/sign-in"
        )
        assert ACCESS_COOKIE not in client.cookies


def test_concurrent_sign_up(
    client: TestClient, codes: list[str], database: pathlib.Path
) -> None:
    client.post("/sign-in", data={"email": "reauth@example.com"})
    with sqlite3.connect(database) as db:
        db.execute("INSERT INTO users (email) VALUES ('reauth@example.com')")
        db.commit()
        response = client.post("/verify", data={"code": codes[0]})
        assert response.status_code == 409
        assert "Request a new code" in response.text
        assert not client.cookies
        assert db.execute("SELECT id FROM email_otps").fetchone() is None
        assert db.execute("SELECT id FROM authentication_sessions").fetchone() is None


@pytest.mark.parametrize("email", ["invalid", "a" * 321 + "@example.com"])
def test_invalid_email(
    client: TestClient, codes: list[str], database: pathlib.Path, email: str
) -> None:
    response = client.post("/sign-in", data={"email": email})
    assert response.status_code == 422
    assert "Check your details" in response.text
    assert not codes and AUTH_COOKIE not in client.cookies
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM email_otps").fetchone() is None


def test_attempt_limit(
    client: TestClient, codes: list[str], database: pathlib.Path
) -> None:
    client.post("/sign-in", data={"email": "reauth@example.com"})
    for _ in range(4):
        assert client.post("/verify", data={"code": "wrong"}).status_code == 401
    assert (
        client.post(
            "/verify", data={"code": "wrong"}, follow_redirects=False
        ).status_code
        == 303
    )
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM email_otps").fetchone() is None
        assert db.execute("SELECT id FROM users").fetchone() is None


@pytest.mark.parametrize("route", ["/sign-in", "/verify", "/sign-out"])
def test_origin(client: TestClient, route: str) -> None:
    del client.headers["origin"]
    assert client.post(route).status_code == 403
    assert (
        client.post(route, headers={"origin": "https://example.com"}).status_code == 403
    )


def test_sign_out(client: TestClient, codes: list[str]) -> None:
    client.post("/sign-in", data={"email": "reauth@example.com"})
    client.post("/verify", data={"code": codes[0]})
    access = client.cookies[ACCESS_COOKIE]
    assert client.post("/sign-out", follow_redirects=False).status_code == 303
    assert ACCESS_COOKIE not in client.cookies
    client.cookies.set(ACCESS_COOKIE, access)
    assert client.get("/", follow_redirects=False).headers["location"] == "/sign-in"
