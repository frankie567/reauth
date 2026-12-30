import base64
import datetime
import hashlib
import json
from typing import TypedDict

import cbor2
import pytest
import sqlalchemy as sa
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

from reauth.factors.webauthn import (
    AttestationRejectedException,
    InvalidAuthenticationException,
    InvalidRegistrationException,
    VerifiedRegistration,
    WebAuthnEnrollment,
)
from reauth.factors.webauthn.state import InvalidStateException
from tests.webauthn import (
    CREDENTIAL_ID,
    PUBLIC_KEY,
    RP,
    Factor,
    make_factor,
    response,
    seed_enrollment,
    seed_state,
)


class AssertionResponseOptions(TypedDict, total=False):
    handle: bytes | None
    challenge: bytes
    origin: str
    counter: int
    flags: int
    credential_id: bytes


@pytest.mark.parametrize(
    "settings",
    [
        {"resident_key": "invalid"},
        {"user_verification": "invalid"},
        {"authenticator_attachment": "invalid"},
        {"attestation": "invalid"},
        {"attestation_roots": {"invalid": [b"pem"]}},
    ],
)
@pytest.mark.anyio
async def test_invalid_setting(
    webauthn_factor: Factor,
    webauthn_tables: tuple[sa.Table, sa.Table],
    settings: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        make_factor(webauthn_factor.connection, webauthn_tables, **settings)


@pytest.mark.parametrize(
    ("resident_key", "verification", "attachment", "attestation"),
    [
        ("required", "preferred", "platform", "indirect"),
        ("discouraged", "discouraged", "cross-platform", "direct"),
        ("preferred", "required", None, "enterprise"),
    ],
)
@pytest.mark.anyio
async def test_configured_options(
    webauthn_factor: Factor,
    webauthn_tables: tuple[sa.Table, sa.Table],
    resident_key: str,
    verification: str,
    attachment: str | None,
    attestation: str,
) -> None:
    factor = make_factor(
        webauthn_factor.connection,
        webauthn_tables,
        resident_key=resident_key,
        user_verification=verification,
        authenticator_attachment=attachment,
        attestation=attestation,
    )
    _, creation = await factor.start_enrollment(
        identity_id=42, session_id=5, user_name="account"
    )
    selection = creation["authenticatorSelection"]
    assert selection["residentKey"] == resident_key
    assert selection["requireResidentKey"] is (resident_key == "required")
    assert selection["userVerification"] == verification
    assert selection.get("authenticatorAttachment") == attachment
    assert creation["attestation"] == attestation
    _, request = await factor.start_authentication(session_id=5)
    assert request["userVerification"] == verification


@pytest.mark.anyio
async def test_start_options_and_storage(
    webauthn_factor: Factor, webauthn_tables: tuple[sa.Table, sa.Table]
) -> None:
    for credential_id in (CREDENTIAL_ID, b"\xfb\xff"):
        await seed_enrollment(webauthn_factor, webauthn_tables, credential_id)
    enrollment = await webauthn_factor.start_enrollment(
        identity_id=42, session_id=5, user_name="account"
    )
    bound = await webauthn_factor.start_authentication(identity_id=42, session_id=5)
    discovery = await webauthn_factor.start_authentication(session_id=5)
    creation = enrollment[1]
    descriptors = [
        {"id": "bGFwdG9w", "type": "public-key"},
        {"id": "-_8", "type": "public-key"},
    ]
    assert creation["user"]["id"] == bytes_to_base64url((42).to_bytes(16))
    assert creation["authenticatorSelection"] == {
        "residentKey": "preferred",
        "requireResidentKey": False,
        "userVerification": "required",
    }
    assert creation["attestation"] == "none"
    assert creation["excludeCredentials"] == descriptors
    for parameter in creation["pubKeyCredParams"]:
        assert type(parameter["alg"]) is int
        assert type(parameter["type"]) is str
    assert bound[1]["allowCredentials"] == descriptors
    assert "allowCredentials" not in discovery[1]
    for _, request in (bound, discovery):
        assert request["rpId"] == RP
        assert request["userVerification"] == "required"
    with pytest.raises(InvalidAuthenticationException):
        await webauthn_factor.start_authentication(identity_id=7, session_id=5)
    rows = (
        (
            await webauthn_factor.connection.execute(
                sa.select(webauthn_tables[1]).order_by(webauthn_tables[1].c.id)
            )
        )
        .mappings()
        .all()
    )
    assert len({r["challenge"] for r in rows}) == 3
    assert [r["allowed_credential_ids"] for r in rows] == [
        None,
        ["bGFwdG9w", "-_8"],
        None,
    ]
    for (token, options), row in zip((enrollment, bound, discovery), rows, strict=True):
        encoded = json.dumps(options)
        assert token not in encoded
        assert json.loads(encoded)["challenge"] == base64.urlsafe_b64encode(
            row["challenge"]
        ).decode().rstrip("=")
        assert (
            row["token_identifier"]
            == webauthn_factor.state_service.token_provider.parse(token).identifier
        )


@pytest.mark.parametrize("reject", [False, True])
@pytest.mark.anyio
async def test_finish_enrollment(
    webauthn_factor: Factor, webauthn_tables: tuple[sa.Table, sa.Table], reject: bool
) -> None:
    token = await seed_state(webauthn_factor, webauthn_tables, "enrollment", 42)
    if reject:

        async def reject_none(registration: VerifiedRegistration) -> bool:
            assert isinstance(registration, VerifiedRegistration)
            assert type(registration.fmt) is str
            assert type(registration.credential_type) is str
            assert registration.credential_type == "public-key"
            assert type(registration.credential_device_type) is str
            assert registration.credential_device_type == "single_device"
            assert registration.user_verified
            assert not registration.credential_backed_up
            assert registration.aaguid == "00000000-0000-0000-0000-000000000000"
            assert (
                cbor2.loads(registration.attestation_object)["fmt"] == registration.fmt
            )
            return registration.fmt != "none"

        webauthn_factor.accept_attestation = reject_none
        with pytest.raises(AttestationRejectedException):
            await webauthn_factor.finish_enrollment(
                state_token=token, session_id=5, credential=response(registration=True)
            )
        assert (
            await webauthn_factor.connection.scalar(sa.select(webauthn_tables[0].c.id))
            is None
        )
    else:
        enrolled = await webauthn_factor.finish_enrollment(
            state_token=token, session_id=5, credential=response(registration=True)
        )
        assert enrolled == WebAuthnEnrollment(
            enrolled.id,
            42,
            RP,
            webauthn_factor.identifier,
            CREDENTIAL_ID,
            PUBLIC_KEY,
            8,
        )
        assert await webauthn_factor.get_enrollments(42) == [enrolled]
    assert (
        await webauthn_factor.connection.scalar(sa.select(webauthn_tables[1].c.id))
        is None
    )


@pytest.mark.anyio
@pytest.mark.parametrize("existing_rp", [RP, "other.example"])
async def test_registration_with_credential_id_from_another_factor(
    webauthn_factor: Factor,
    webauthn_tables: tuple[sa.Table, sa.Table],
    existing_rp: str,
) -> None:
    enrollments, _ = webauthn_tables
    await webauthn_factor.connection.execute(
        enrollments.insert().values(
            identity_id=17,
            rp_id=existing_rp,
            factor_identifier="other-factor",
            credential_id=CREDENTIAL_ID,
            public_key=PUBLIC_KEY,
            sign_count=7,
        )
    )
    token = await seed_state(webauthn_factor, webauthn_tables, "enrollment", 42)
    registration = webauthn_factor.finish_enrollment(
        state_token=token, session_id=5, credential=response(registration=True)
    )
    if existing_rp == RP:
        with pytest.raises(InvalidRegistrationException):
            await registration
    else:
        enrollment = await registration
        assert enrollment.rp_id == RP
        assert enrollment.identity_id == 42


@pytest.mark.anyio
async def test_invalid_registration(
    webauthn_factor: Factor, webauthn_tables: tuple[sa.Table, sa.Table]
) -> None:
    token = await seed_state(webauthn_factor, webauthn_tables, "enrollment", 42)
    with pytest.raises(InvalidRegistrationException):
        await webauthn_factor.finish_enrollment(
            state_token=token,
            session_id=5,
            credential=response(registration=True, flags=1),
        )
    assert await webauthn_factor.get_enrollments(42) == []
    assert (
        await webauthn_factor.connection.scalar(sa.select(webauthn_tables[1].c.id))
        is None
    )


@pytest.mark.parametrize(
    ("identity_id", "handle"), [(42, None), (None, (42).to_bytes(16))]
)
@pytest.mark.anyio
async def test_finish_authentication(
    webauthn_factor: Factor,
    webauthn_tables: tuple[sa.Table, sa.Table],
    identity_id: int | None,
    handle: bytes | None,
) -> None:
    await seed_enrollment(webauthn_factor, webauthn_tables)
    token = await seed_state(webauthn_factor, webauthn_tables, identity_id=identity_id)
    credential = response(handle=handle)
    result = await webauthn_factor.finish_authentication(
        state_token=token, session_id=5, credential=credential
    )
    assert result.identity_id == 42
    assert (
        await webauthn_factor.connection.scalar(
            sa.select(webauthn_tables[0].c.sign_count)
        )
        == 8
    )
    with pytest.raises(InvalidStateException):
        await webauthn_factor.finish_authentication(
            state_token=token, session_id=5, credential=credential
        )


@pytest.mark.parametrize(
    ("identity_id", "args"),
    [
        (None, {"handle": None}),
        (None, {"handle": b"other"}),
        (17, {}),
        (42, {"credential_id": b"added-later"}),
        (42, {"origin": "https://other.example.com"}),
        (42, {"challenge": b"other"}),
        (42, {"counter": 7}),
        (42, {"flags": 1}),
    ],
)
@pytest.mark.anyio
async def test_rejected_assertions(
    webauthn_factor: Factor,
    webauthn_tables: tuple[sa.Table, sa.Table],
    identity_id: int | None,
    args: AssertionResponseOptions,
) -> None:
    await seed_enrollment(
        webauthn_factor, webauthn_tables, args.get("credential_id", CREDENTIAL_ID)
    )
    token = await seed_state(webauthn_factor, webauthn_tables, identity_id=identity_id)
    with pytest.raises(InvalidAuthenticationException):
        await webauthn_factor.finish_authentication(
            state_token=token, session_id=5, credential=response(**args)
        )
    assert (
        await webauthn_factor.connection.scalar(sa.select(webauthn_tables[1].c.id))
        is None
    )
    assert (
        await webauthn_factor.connection.scalar(
            sa.select(webauthn_tables[0].c.sign_count)
        )
        == 7
    )


@pytest.mark.parametrize(
    "mismatch", ["session_id", "ceremony", "factor_identifier", "rp_id", "expiry"]
)
@pytest.mark.anyio
async def test_state_binding(
    webauthn_factor: Factor, webauthn_tables: tuple[sa.Table, sa.Table], mismatch: str
) -> None:
    token = await seed_state(
        webauthn_factor, webauthn_tables, expires_at=0 if mismatch == "expiry" else None
    )
    with pytest.raises(InvalidStateException):
        await webauthn_factor.state_service.consume(
            token,
            session_id="different" if mismatch == "session_id" else 5,
            ceremony="enrollment" if mismatch == "ceremony" else "authentication",
            factor_identifier=(
                "different"
                if mismatch == "factor_identifier"
                else webauthn_factor.identifier
            ),
            rp_id="different" if mismatch == "rp_id" else RP,
        )


@pytest.mark.parametrize("trusted", [True, False])
@pytest.mark.anyio
async def test_packed_attestation_roots(
    webauthn_factor: Factor, webauthn_tables: tuple[sa.Table, sa.Table], trusted: bool
) -> None:
    """Validate a signed packed attestation using the application's configured roots."""
    token = await seed_state(webauthn_factor, webauthn_tables, "enrollment", 42)
    credential = response(registration=True)
    fields = credential["response"]
    assert isinstance(fields, dict)
    attestation = cbor2.loads(base64url_to_bytes(fields["attestationObject"]))
    signer = Ed25519PrivateKey.generate()
    now = datetime.datetime.now(datetime.UTC)

    def certificate(
        name: x509.Name,
        key: Ed25519PrivateKey,
        issuer_name: x509.Name,
        issuer_key: Ed25519PrivateKey,
        ca: bool,
    ) -> x509.Certificate:
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=None), critical=True
            )
            .sign(issuer_key, None)
        )

    root_key = Ed25519PrivateKey.generate()
    root_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test root")])
    leaf_name = x509.Name(
        [
            x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "FR"),
            x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Reauth"),
            x509.NameAttribute(
                x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"
            ),
            x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test authenticator"),
        ]
    )
    leaf = certificate(leaf_name, signer, root_name, root_key, False)
    trusted_key = root_key if trusted else Ed25519PrivateKey.generate()
    root = certificate(root_name, trusted_key, root_name, trusted_key, True)
    factor = make_factor(
        webauthn_factor.connection,
        webauthn_tables,
        attestation_roots={"packed": [root.public_bytes(Encoding.PEM)]},
    )
    client_hash = hashlib.sha256(base64url_to_bytes(fields["clientDataJSON"])).digest()
    attestation.update(
        fmt="packed",
        attStmt={
            "alg": -8,
            "sig": signer.sign(attestation["authData"] + client_hash),
            "x5c": [leaf.public_bytes(Encoding.DER)],
        },
    )
    fields["attestationObject"] = bytes_to_base64url(cbor2.dumps(attestation))
    if trusted:
        enrollment = await factor.finish_enrollment(
            state_token=token, session_id=5, credential=credential
        )
        assert enrollment.credential_id == CREDENTIAL_ID
    else:
        with pytest.raises(InvalidRegistrationException):
            await factor.finish_enrollment(
                state_token=token, session_id=5, credential=credential
            )
