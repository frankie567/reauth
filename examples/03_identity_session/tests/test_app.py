import collections.abc
import datetime
import pathlib
import sqlite3

import pytest
from fastapi.testclient import TestClient
from reauth.factors.password.pwdlib import PwdlibPasswordHash

from main import app

ORIGIN = "https://testserver.local"


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    monkeypatch.setenv("TOKEN_KEY", "ab" * 32)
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


def test_session_lifecycle(client: TestClient) -> None:
    credentials = {"email": "reauth@example.com", "password": "example-password"}
    assert client.post("/sign-up", json=credentials).status_code == 409
    response = client.post("/sign-in", json=credentials)
    assert response.headers["cache-control"] == "no-store"
    pair = response.json()
    headers = {"Authorization": f"Bearer {pair['access_token']}"}
    assert client.get("/me", headers=headers).json() == {
        "id": 1,
        "factors": ["password"],
    }
    body = {"refresh_token": pair["refresh_token"]}
    replacement = client.post("/refresh", json=body).json()
    assert client.get("/me", headers=headers).status_code == 401
    headers = {"Authorization": f"Bearer {replacement['access_token']}"}
    assert client.get("/me", headers=headers).status_code == 200
    assert client.post("/refresh", json=body).status_code == 401
    assert client.get("/me", headers=headers).status_code == 401
    assert (
        client.post(
            "/refresh", json={"refresh_token": replacement["refresh_token"]}
        ).status_code
        == 401
    )


def test_demo(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.url.path == "/demo"
    assert 'property="og:image"' in response.text


def test_revoke(client: TestClient) -> None:
    pair = client.post(
        "/sign-in", json={"email": "reauth@example.com", "password": "example-password"}
    ).json()
    headers = {"Authorization": f"Bearer {pair['access_token']}"}
    assert client.post("/sign-out", headers=headers).status_code == 204
    assert client.get("/me", headers=headers).status_code == 401
    assert (
        client.post(
            "/refresh", json={"refresh_token": pair["refresh_token"]}
        ).status_code
        == 401
    )


def test_refresh_deadline(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.datetime(2026, 1, 5, tzinfo=datetime.UTC)

    def timestamp() -> int:
        return int(now.timestamp())

    monkeypatch.setattr("reauth.identity_session.get_current_timestamp", timestamp)
    monkeypatch.setattr(
        "reauth.integrations.sqlalchemy.identity_session.get_current_timestamp",
        timestamp,
    )
    pair = client.post(
        "/sign-in", json={"email": "reauth@example.com", "password": "example-password"}
    ).json()
    assert pair["expires_at"] == timestamp() + 300

    now += datetime.timedelta(days=7, minutes=-2)
    replacement = client.post(
        "/refresh", json={"refresh_token": pair["refresh_token"]}
    ).json()
    now += datetime.timedelta(minutes=2)
    assert replacement["expires_at"] == timestamp()
    response = client.post(
        "/refresh", json={"refresh_token": replacement["refresh_token"]}
    )
    assert response.status_code == 401


def test_unknown_email(client: TestClient, database: pathlib.Path) -> None:
    with sqlite3.connect(database) as connection:
        connection.execute("DELETE FROM users")
    response = client.post(
        "/sign-in", json={"email": "reauth@example.com", "password": "example-password"}
    )
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid email or password"}
