import base64
import collections.abc
import hashlib
import json
import pathlib
import sqlite3
import typing

import cbor2
import pytest
import sqlalchemy.exc
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
    assert client.post("/register/finish", json={}).status_code == 400
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM users").fetchone() is None
        assert db.execute("SELECT id FROM passkey_challenges").fetchone() is None


def test_discovery(client: TestClient) -> None:
    assert client.get("/sign-in").status_code == 200
    assert client.post("/sign-in/start").status_code == 403
    client.headers["origin"] = ORIGIN
    assert not client.post("/sign-in/start").json().get("allowCredentials")
    assert client.post("/sign-in/finish", json={}).status_code == 400


@pytest.mark.parametrize("path", ["/add/start", "/add/finish"])
def test_expired_session(client: TestClient, path: str) -> None:
    response = client.post(path, headers={"origin": ORIGIN}, json={})
    assert response.history[0].status_code == 303
    assert response.url.path == "/sign-in"


def encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def credential(
    options: dict[str, typing.Any],
    key: Ed25519PrivateKey,
    *,
    user_handle: str | None = None,
) -> dict[str, typing.Any]:
    registration = user_handle is None
    client_data = json.dumps(
        {
            "type": "webauthn.create" if registration else "webauthn.get",
            "challenge": options["challenge"],
            "origin": ORIGIN,
        }
    ).encode()
    public_key = key.public_key().public_bytes_raw()
    credential_id = hashlib.sha256(public_key).digest()
    rp_id = options["rp"]["id"] if registration else options["rpId"]
    auth_data = hashlib.sha256(rp_id.encode()).digest()
    fields = {"clientDataJSON": encode(client_data)}
    if user_handle is None:
        auth_data += bytes([0x45]) + bytes(4) + bytes(16)
        auth_data += len(credential_id).to_bytes(2) + credential_id
        auth_data += cbor2.dumps({1: 1, 3: -8, -1: 6, -2: public_key})
        fields["attestationObject"] = encode(
            cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}})
        )
    else:
        auth_data += bytes([0x05]) + (1).to_bytes(4)
        fields["authenticatorData"] = encode(auth_data)
        fields["userHandle"] = user_handle
        fields["signature"] = encode(
            key.sign(auth_data + hashlib.sha256(client_data).digest())
        )
    return {
        "id": encode(credential_id),
        "rawId": encode(credential_id),
        "type": "public-key",
        "response": fields,
    }


def register_and_sign_in(client: TestClient, username: str) -> str:
    client.headers["origin"] = ORIGIN
    key = Ed25519PrivateKey.generate()
    creation = client.post("/register/start", data={"username": username}).json()
    first = credential(creation, key)
    assert client.post("/register/finish", json=first).json() == {"next": "/sign-in"}
    request = client.post("/sign-in/start").json()
    assertion = credential(request, key, user_handle=creation["user"]["id"])
    assert client.post("/sign-in/finish", json=assertion).json() == {"next": "/"}
    return first["id"]


def test_manage_passkeys(client: TestClient) -> None:
    first = register_and_sign_in(client, "alice")
    assert client.post("/keys/1/remove").status_code == 409
    client.cookies.delete("authentication")
    start = client.post("/add/start")
    assert "authentication" not in start.cookies
    addition = start.json()
    assert addition["excludeCredentials"] == [{"id": first, "type": "public-key"}]
    second = credential(addition, Ed25519PrivateKey.generate())
    assert client.post("/add/finish", json=second).json() == {"next": "/"}
    assert client.post("/add/finish", json=second).status_code == 400
    assert "Laptop" in client.post("/keys/2/rename", data={"label": "Laptop"}).text
    response = client.post("/keys/1/remove")
    assert "Laptop" in response.text and "My passkey" not in response.text


def test_enrollment_cannot_switch_sessions(client: TestClient) -> None:
    register_and_sign_in(client, "alice")
    creation = client.post("/register/start", data={"username": "bob"}).json()
    registration = credential(creation, Ed25519PrivateKey.generate())
    assert client.post("/add/finish", json=registration).status_code == 400

    addition = client.post("/add/start").json()
    second = credential(addition, Ed25519PrivateKey.generate())
    assert client.post("/register/finish", json=second).status_code == 400
    assert client.post("/add/finish", json=second).status_code == 200


def test_another_account_cannot_manage_keys(
    client: TestClient, database: pathlib.Path
) -> None:
    register_and_sign_in(client, "alice")
    addition = client.post("/add/start").json()
    state = client.cookies["state"]
    client.post("/sign-out")
    register_and_sign_in(client, "bob")
    client.cookies.delete("state")
    client.cookies.set("state", state)
    second = credential(addition, Ed25519PrivateKey.generate())
    assert client.post("/add/finish", json=second).status_code == 400
    assert client.post("/keys/1/remove").status_code == 404
    client.post("/keys/1/rename", data={"label": "Bob"})
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT label FROM webauthn_enrollments WHERE id = 1"
        ).fetchone() == ("My passkey",)


def test_username_taken_during_registration(
    client: TestClient, database: pathlib.Path
) -> None:
    client.headers["origin"] = ORIGIN
    creation = client.post("/register/start", data={"username": "alice"}).json()
    with sqlite3.connect(database) as db:
        db.execute("INSERT INTO users VALUES ('other','alice')")
    response = credential(creation, Ed25519PrivateKey.generate())
    assert client.post("/register/finish", json=response).status_code == 409
    assert client.post("/register/finish", json=response).status_code == 400
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT id FROM webauthn_enrollments").fetchone() is None
        assert db.execute("SELECT id FROM passkey_challenges").fetchone() is None


def test_unrelated_registration_error(
    client: TestClient, database: pathlib.Path
) -> None:
    client.headers["origin"] = ORIGIN
    creation = client.post("/register/start", data={"username": "alice"}).json()
    identity_id = base64.urlsafe_b64decode(creation["user"]["id"] + "==").hex()
    with sqlite3.connect(database) as db:
        db.execute("INSERT INTO users VALUES (?, 'bob')", (identity_id,))
    response = credential(creation, Ed25519PrivateKey.generate())
    with pytest.raises(sqlalchemy.exc.IntegrityError):
        client.post("/register/finish", json=response)
