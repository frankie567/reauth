import collections.abc
import pathlib
import sqlite3
import urllib.parse
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from reauth.factors.oauth2.base import OAuth2Email, TokenResponse
from reauth.integrations.sqlalchemy.oauth2 import SQLAlchemyOIDCFactor

from main import app

ORIGIN = "https://testserver.local"
CREDENTIALS = {"email": "reauth@example.com", "password": "test password"}


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    monkeypatch.setenv("TOKEN_KEY", "ab" * 32)
    monkeypatch.setenv("APP_ORIGIN", ORIGIN)
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("OIDC_CLIENT_ID", "client")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "example")
    monkeypatch.setenv("OIDC_DISCOVERY_ENDPOINT", "https://example.com/discovery")
    monkeypatch.setattr(
        SQLAlchemyOIDCFactor,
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


def start(client: TestClient, *, link: bool = False) -> str:
    response = client.post(
        "/link" if link else "/sign-in",
        headers={"origin": ORIGIN},
        follow_redirects=False,
    )
    params = urllib.parse.parse_qs(
        urllib.parse.urlsplit(response.headers["location"]).query
    )
    assert params["redirect_uri"] == [ORIGIN + "/callback"]
    assert params["state"] == [client.cookies["oauth_state"]]
    assert params["code_challenge_method"] == ["S256"]
    if link:
        assert params["scope"] == ["openid"]
        assert params["prompt"] == ["select_account"]
    else:
        assert set(params["scope"][0].split()) == {"openid", "email"}
    assert params["nonce"]
    return params["state"][0]


@pytest.fixture
def provider_email(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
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
    monkeypatch.setattr(SQLAlchemyOIDCFactor, "exchange_code", exchange)
    get_email = AsyncMock(return_value=OAuth2Email("Reauth@example.com", True))
    monkeypatch.setattr(SQLAlchemyOIDCFactor, "get_email", get_email)
    return get_email


def test_sign_in(
    client: TestClient, database: pathlib.Path, provider_email: AsyncMock
) -> None:
    for _ in range(2):
        state = start(client)
        response = client.get("/callback", params={"state": state, "code": "code"})
        assert "Identity 1" in response.text
        assert CREDENTIALS["email"] in response.text
        assert "oauth_state" not in client.cookies
        client.post("/sign-out", headers={"origin": ORIGIN})
    provider_email.assert_awaited_once()
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM users").fetchall() == [(1,)]
        assert db.execute(
            "SELECT provider,account_id,access_token,refresh_token,id_token FROM oauth2_enrollments"
        ).fetchall() == [("oidc_client", "123", "provider-token", "refresh", "id")]


@pytest.mark.usefixtures("database")
@pytest.mark.parametrize(
    "name", ["OIDC_DISCOVERY_ENDPOINT", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET"]
)
def test_missing_configuration(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(name)
    with pytest.raises(RuntimeError, match=name), TestClient(app):
        pass


def test_password_sign_in(client: TestClient) -> None:
    assert client.post("/sign-up", data=CREDENTIALS).status_code == 403
    client.headers["origin"] = ORIGIN
    assert client.get("/sign-up").status_code == 200
    assert client.post("/sign-up", data=CREDENTIALS).url.path == "/sign-in"
    wrong = {**CREDENTIALS, "password": "wrong"}
    assert client.post("/sign-in/password", data=wrong).status_code == 401
    response = client.post("/sign-in/password", data=CREDENTIALS)
    assert "Identity 1" in response.text
    assert CREDENTIALS["email"] in response.text


def test_link_after_email_conflict(
    client: TestClient,
    database: pathlib.Path,
    provider_email: AsyncMock,
) -> None:
    client.headers["origin"] = ORIGIN
    client.post("/sign-up", data=CREDENTIALS)
    state = start(client)
    response = client.get("/callback", params={"state": state, "code": "code"})
    assert response.status_code == 409
    assert "Sign in with your original method" in response.text
    assert "access_token" not in client.cookies
    assert "oauth_state" not in client.cookies
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT email FROM users").fetchall() == [
            (CREDENTIALS["email"],)
        ]
        assert db.execute("SELECT id FROM oauth2_enrollments").fetchone() is None
        assert db.execute("SELECT id FROM oauth2_states").fetchone() is None
        assert db.execute("SELECT id FROM identity_sessions").fetchone() is None
    response = client.post("/sign-in/password", data=CREDENTIALS)
    assert "Identity 1" in response.text
    assert 'action="/link"' in response.text
    assert 'type="password"' not in response.text
    access = client.cookies["access_token"]
    state = start(client, link=True)
    response = client.get("/callback", params={"state": state, "code": "link"})
    assert "OpenID Connect is linked" in response.text
    assert client.cookies["access_token"] == access
    assert "oauth_state" not in client.cookies
    assert (
        "Sign-in failed"
        in client.get("/callback", params={"state": state, "code": "link"}).text
    )
    client.post("/sign-out")
    response = client.get("/callback", params={"state": start(client), "code": "again"})
    assert "Identity 1" in response.text
    provider_email.assert_awaited_once()
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM users").fetchall() == [(1,)]
        assert db.execute(
            "SELECT identity_id,account_id FROM oauth2_enrollments"
        ).fetchall() == [(1, "123")]


@pytest.mark.usefixtures("provider_email")
@pytest.mark.parametrize("sign_back_in", [False, True])
def test_sign_out_cancels_pending_link(
    client: TestClient, database: pathlib.Path, sign_back_in: bool
) -> None:
    assert client.post("/link").status_code == 403
    client.headers["origin"] = ORIGIN
    assert client.post("/link").url.path == "/sign-in"
    client.post("/sign-up", data=CREDENTIALS)
    client.post("/sign-in/password", data=CREDENTIALS)
    state = start(client, link=True)
    client.post("/sign-out")
    assert "oauth_state" not in client.cookies
    assert "access_token" not in client.cookies
    if sign_back_in:
        client.post("/sign-in/password", data=CREDENTIALS)
    response = client.get("/callback", params={"state": state, "code": "link"})
    assert "Sign-in failed" in response.text
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM oauth2_enrollments").fetchone() is None


@pytest.mark.usefixtures("provider_email")
def test_cannot_link_another_users_provider_account(
    client: TestClient, database: pathlib.Path
) -> None:
    client.headers["origin"] = ORIGIN
    client.post("/sign-up", data=CREDENTIALS)
    client.post("/sign-in/password", data=CREDENTIALS)
    with sqlite3.connect(database) as db:
        db.execute(
            "INSERT INTO oauth2_enrollments (identity_id,provider,account_id,access_token,scope) VALUES (2, 'oidc_client', '123', 'original', '[]')"
        )
    state = start(client, link=True)
    response = client.get("/callback", params={"state": state, "code": "link"})
    assert "Sign-in failed" in response.text
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT identity_id,access_token FROM oauth2_enrollments"
        ).fetchall() == [(2, "original")]


@pytest.mark.parametrize("path", ["/sign-up", "/sign-in/password"])
def test_invalid_credentials_form(client: TestClient, path: str) -> None:
    response = client.post(
        path, headers={"origin": ORIGIN}, data={**CREDENTIALS, "email": "invalid"}
    )
    assert response.status_code == 422
    assert "Enter a valid email" in response.text
    assert CREDENTIALS["password"] not in response.text


@pytest.mark.usefixtures("provider_email")
def test_password_rejects_oidc_email(client: TestClient) -> None:
    client.headers["origin"] = ORIGIN
    response = client.get("/callback", params={"state": start(client), "code": "code"})
    assert "Identity 1" in response.text
    client.post("/sign-out")
    response = client.post("/sign-up", data=CREDENTIALS)
    assert response.status_code == 409
    assert "Sign in with your original method" in response.text
    assert client.post("/sign-in/password", data=CREDENTIALS).status_code == 401
    assert "access_token" not in client.cookies


@pytest.mark.parametrize(
    "address",
    [
        None,
        OAuth2Email("invalid", True),
        OAuth2Email("reauth@example.com", False),
        OAuth2Email("reauth@example.com", None),
    ],
)
def test_oidc_needs_an_email(
    client: TestClient,
    database: pathlib.Path,
    provider_email: AsyncMock,
    address: OAuth2Email | None,
) -> None:
    provider_email.return_value = address
    response = client.get("/callback", params={"state": start(client), "code": "code"})
    assert "Sign-in failed" in response.text
    assert "access_token" not in client.cookies
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM users").fetchone() is None
        assert db.execute("SELECT id FROM oauth2_states").fetchone() is None


def test_start_failure(
    client: TestClient, database: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        SQLAlchemyOIDCFactor,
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
        response = client.get(
            "/callback", params={"state": value, "error": "access_denied"}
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
