import collections.abc
import pathlib
import sqlite3

import pytest
from fastapi.testclient import TestClient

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
        yield client


def test_registration(client: TestClient, database: pathlib.Path) -> None:
    client.headers["origin"] = ORIGIN
    response = client.post("/register/start", data={"username": "alice"})
    options = response.json()
    assert options["user"]["name"] == "alice"
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["rp"]["id"] == "testserver.local"
    assert client.post("/finish", json={}).status_code == 400
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM users").fetchone() is None
        assert db.execute("SELECT id FROM webauthn_states").fetchone() is None


def test_discovery(client: TestClient) -> None:
    assert client.get("/sign-in").status_code == 200
    assert client.post("/sign-in/start").status_code == 403
    client.headers["origin"] = ORIGIN
    assert not client.post("/sign-in/start").json().get("allowCredentials")
    assert client.post("/finish", json={}).status_code == 400


def test_expired_session(client: TestClient) -> None:
    response = client.post("/add/start", headers={"origin": ORIGIN})
    assert response.history[0].status_code == 303
    assert response.url.path == "/sign-in"


def test_manage_passkeys(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, database: pathlib.Path
) -> None:
    import types
    from unittest.mock import Mock

    import webauthn

    client.headers["origin"] = ORIGIN
    monkeypatch.setattr(
        webauthn,
        "verify_registration_response",
        Mock(
            side_effect=[
                types.SimpleNamespace(
                    credential_id=key, credential_public_key=b"public", sign_count=0
                )
                for key in [b"first", b"second"]
            ]
        ),
    )
    client.post("/register/start", data={"username": "alice"})
    assert client.post("/finish", json={}).json() == {"next": "/sign-in"}
    with sqlite3.connect(database) as db:
        handle = bytes.fromhex(db.execute("SELECT id FROM users").fetchone()[0])
    monkeypatch.setattr(
        "reauth.factors.webauthn.parse_authentication_credential_json",
        Mock(
            return_value=types.SimpleNamespace(
                raw_id=b"first", response=types.SimpleNamespace(user_handle=handle)
            )
        ),
    )
    monkeypatch.setattr(
        webauthn,
        "verify_authentication_response",
        Mock(return_value=types.SimpleNamespace(new_sign_count=1)),
    )
    client.post("/sign-in/start")
    assert client.post("/finish", json={}).json() == {"next": "/"}
    assert client.post("/keys/1/remove").status_code == 409
    assert len(client.post("/add/start").json()["excludeCredentials"]) == 1
    assert client.post("/finish", json={}).status_code == 200
    assert "Laptop" in client.post("/keys/2/rename", data={"label": "Laptop"}).text
    response = client.post("/keys/1/remove")
    assert "Laptop" in response.text and "My passkey" not in response.text


def test_username_taken_during_registration(
    client: TestClient, database: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types
    from unittest.mock import Mock

    import webauthn

    client.headers["origin"] = ORIGIN
    client.post("/register/start", data={"username": "alice"})
    with sqlite3.connect(database) as db:
        db.execute("INSERT INTO users VALUES ('other','alice')")
    monkeypatch.setattr(
        webauthn,
        "verify_registration_response",
        Mock(
            return_value=types.SimpleNamespace(
                credential_id=b"first", credential_public_key=b"public", sign_count=0
            )
        ),
    )
    assert client.post("/finish", json={}).status_code == 409
    assert client.post("/finish", json={}).status_code == 400
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM webauthn_enrollments").fetchone() is None
        assert db.execute("SELECT id FROM webauthn_states").fetchone() is None
