import collections.abc
import pathlib
import sqlite3
import urllib.parse
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from reauth.factors.oauth2.base import TokenResponse
from reauth.integrations.sqlalchemy.oauth2 import SQLAlchemyAppleOAuth2Factor

from main import app

ORIGIN = "https://testserver.local"


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    monkeypatch.setenv("TOKEN_KEY", "ab" * 32)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("APPLE_CLIENT_ID", "client")
    monkeypatch.setenv("APPLE_PRIVATE_KEY", "example")
    monkeypatch.setenv("APPLE_KEY_ID", "example")
    monkeypatch.setenv("APPLE_TEAM_ID", "example")

    monkeypatch.setattr(
        SQLAlchemyAppleOAuth2Factor,
        "_get_discovery_document",
        AsyncMock(
            return_value={"authorization_endpoint": "https://example.com/authorize"}
        ),
    )
    return path


@pytest.fixture
def client(database: pathlib.Path) -> collections.abc.Iterator[TestClient]:
    with TestClient(app, base_url=ORIGIN) as client:
        yield client


def start(client: TestClient) -> str:
    response = client.post(
        "/sign-in", headers={"origin": ORIGIN}, follow_redirects=False
    )
    params = urllib.parse.parse_qs(
        urllib.parse.urlsplit(response.headers["location"]).query
    )
    assert params["redirect_uri"] == [ORIGIN + "/callback"]
    assert params["state"] == [client.cookies["oauth_state"]]
    assert params["response_mode"] == ["form_post"]
    cookie = response.headers["set-cookie"]
    assert "SameSite=none" in cookie
    assert "Secure" in cookie and "HttpOnly" in cookie
    assert "Max-Age=600" in cookie
    assert params["nonce"]
    return params["state"][0]


def test_sign_in(
    client: TestClient, database: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exchange = AsyncMock(
        return_value=TokenResponse(
            account_id="123",
            access_token="provider-token",
            expires_at=None,
            refresh_token="refresh",
            refresh_token_expires_at=None,
            id_token="id",
        )
    )
    monkeypatch.setattr(SQLAlchemyAppleOAuth2Factor, "exchange_code", exchange)
    for _ in range(2):
        state = start(client)
        response = client.post(
            "/callback",
            headers={"origin": "https://appleid.apple.com"},
            data={"state": state, "code": "code"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/"
        assert any(
            cookie.startswith("access_token=") and "SameSite=lax" in cookie
            for cookie in response.headers.get_list("set-cookie")
        )
        assert "Identity 1" in client.get("/").text
        assert "oauth_state" not in client.cookies
        client.post("/sign-out", headers={"origin": ORIGIN})
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM users").fetchall() == [(1,)]
        assert db.execute(
            "SELECT account_id,access_token,refresh_token,id_token FROM oauth2_enrollments"
        ).fetchall() == [("123", "provider-token", "refresh", "id")]


@pytest.mark.usefixtures("database")
@pytest.mark.parametrize(
    "name", ["APPLE_CLIENT_ID", "APPLE_TEAM_ID", "APPLE_KEY_ID", "APPLE_PRIVATE_KEY"]
)
def test_missing_configuration(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(name)
    with pytest.raises(RuntimeError, match=name), TestClient(app):
        pass


def test_start_failure(
    client: TestClient, database: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        SQLAlchemyAppleOAuth2Factor,
        "get_authorization_url",
        AsyncMock(side_effect=httpx.ConnectError("unavailable")),
    )
    assert client.post("/sign-in", headers={"origin": ORIGIN}).status_code == 503
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM oauth2_states").fetchone() is None


def test_missing_state_cookie(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    exchange = AsyncMock()
    monkeypatch.setattr(SQLAlchemyAppleOAuth2Factor, "exchange_code", exchange)
    state = start(client)
    del client.cookies["oauth_state"]
    response = client.post("/callback", data={"state": state, "code": "code"})
    assert "Sign-in failed" in response.text
    exchange.assert_not_awaited()


def test_rejected_callback(client: TestClient, database: pathlib.Path) -> None:
    assert client.post("/sign-in").status_code == 403
    state = start(client)
    for value in ["wrong", state]:
        response = client.post(
            "/callback",
            headers={"origin": "https://appleid.apple.com"},
            data={"state": value, "error": "access_denied"},
        )
        assert "Sign-in failed" in response.text
        assert "access_token" not in client.cookies
        if value == "wrong":
            assert client.cookies["oauth_state"] == state
            with sqlite3.connect(database) as db:
                assert db.execute("SELECT count(*) FROM oauth2_states").fetchone() == (
                    1,
                )
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM oauth2_states").fetchone() is None
