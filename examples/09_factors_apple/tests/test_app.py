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
    assert (
        "SameSite=lax" in response.headers["set-cookie"]
        and "Secure" in response.headers["set-cookie"]
    )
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
        data = {"state": state, "code": "code"}
        page = client.post("/callback", data=data)
        assert 'action="/callback/finish"' in page.text and state in page.text
        assert client.post("/callback/finish", data=data).status_code == 403
        response = client.post(
            "/callback/finish", headers={"origin": ORIGIN}, data=data
        )
        assert "Identity 1" in response.text
        assert "oauth_state" not in client.cookies
        client.post("/sign-out", headers={"origin": ORIGIN})
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM users").fetchall() == [(1,)]
        assert db.execute(
            "SELECT account_id,access_token,refresh_token,id_token FROM oauth2_enrollments"
        ).fetchall() == [("123", "provider-token", "refresh", "id")]


def test_unconfigured(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APPLE_CLIENT_ID")
    assert "Sign-in is unavailable" in client.get("/sign-in").text
    assert client.post("/sign-in", headers={"origin": ORIGIN}).status_code == 503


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


def test_rejected_callback(client: TestClient, database: pathlib.Path) -> None:
    assert client.post("/sign-in").status_code == 403
    state = start(client)
    for value in ["wrong", state]:
        response = client.post(
            "/callback/finish",
            headers={"origin": ORIGIN},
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
