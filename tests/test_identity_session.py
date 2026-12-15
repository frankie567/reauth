import dataclasses
import datetime
import hashlib
from collections.abc import AsyncGenerator
from unittest.mock import patch

import anyio
import pytest
from sqlalchemy import (
    MetaData,
    insert,
    update,
)
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from reauth.amr import AuthenticationMethodReference
from reauth.identity_session import (
    ExpiredRefreshTokenException,
    ExpiredSessionException,
    IdentitySession,
    InvalidRefreshTokenException,
    InvalidSessionTokenException,
    ReusedRefreshTokenException,
)
from reauth.integrations.sqlalchemy.identity_session import (
    SQLAlchemyIdentitySessionService,
    create_identity_session_table,
)
from reauth.timestamp import get_current_timestamp
from reauth.tokens import (
    ChecksummedTokenProvider,
    HMACTokenVerifier,
)
from reauth.tokens.checksummed import _checksum


def make_provider(prefix: str = "reauth_is_") -> ChecksummedTokenProvider:
    return ChecksummedTokenProvider(
        prefix=prefix,
        verifier=HMACTokenVerifier(current_key_id="test", keys={"test": b"t" * 32}),
    )


def make_rotated_provider() -> ChecksummedTokenProvider:
    return ChecksummedTokenProvider(
        prefix="reauth_is_",
        verifier=HMACTokenVerifier(
            current_key_id="new", keys={"test": b"t" * 32, "new": b"n" * 32}
        ),
    )


def fixed_token(label: str) -> str:
    prefix = "reauth_isr_" if label.startswith("refresh") else "reauth_is_"
    digest = hashlib.sha256(label.encode()).hexdigest()
    value = prefix + digest[:16] + digest[16:48]
    return value + _checksum(value)


async def fixed_verifier(label: str) -> str:
    provider = make_provider(
        "reauth_isr_" if label.startswith("refresh") else "reauth_is_"
    )
    return await provider.verifier.create(provider.parse(fixed_token(label)).secret)


sqlalchemy_meta = MetaData()
identity_session_table = create_identity_session_table(sqlalchemy_meta)


async def store_session(connection: AsyncConnection, session: IdentitySession) -> None:
    await connection.execute(
        insert(identity_session_table).values(**dataclasses.asdict(session))
    )


@pytest.fixture
async def session_engine(
    sqlalchemy_integration_engine: AsyncEngine,
) -> AsyncGenerator[AsyncEngine]:
    async with sqlalchemy_integration_engine.begin() as connection:
        await connection.run_sync(sqlalchemy_meta.create_all)
    try:
        yield sqlalchemy_integration_engine
    finally:
        async with sqlalchemy_integration_engine.begin() as connection:
            await connection.run_sync(sqlalchemy_meta.drop_all)


@pytest.fixture
async def sqlalchemy_connection(
    session_engine: AsyncEngine,
) -> AsyncGenerator[AsyncConnection]:
    async with session_engine.begin() as connection:
        yield connection


def make_service(connection: AsyncConnection) -> SQLAlchemyIdentitySessionService:
    return SQLAlchemyIdentitySessionService(
        connection=connection,
        table=identity_session_table,
        token_provider=make_provider(),
        refresh_token_provider=make_provider("reauth_isr_"),
    )


@pytest.fixture
def identity_session_service(
    sqlalchemy_connection: AsyncConnection,
) -> SQLAlchemyIdentitySessionService:
    return make_service(sqlalchemy_connection)


@pytest.fixture
async def session() -> IdentitySession:
    return IdentitySession(
        id=42,
        family_id=42,
        token_identifier=make_provider().parse(fixed_token("access_token")).identifier,
        token_verifier=await fixed_verifier("access_token"),
        expires_at=get_current_timestamp() + 3600,
        identity_id=1,
        amr=[AuthenticationMethodReference.PWD],
        context={"device": "laptop"},
        refresh_token_identifier=make_provider("reauth_isr_")
        .parse(fixed_token("refresh_token"))
        .identifier,
        refresh_token_verifier=await fixed_verifier("refresh_token"),
        refresh_token_expires_at=get_current_timestamp() + 7200,
    )


@pytest.fixture
async def session_family(
    session_engine: AsyncEngine,
    session: IdentitySession,
) -> list[IdentitySession]:
    family = [
        dataclasses.replace(
            session,
            id=session_id,
            family_id=1,
            token_identifier=make_provider()
            .parse(fixed_token(f"access_{session_id}"))
            .identifier,
            token_verifier=await fixed_verifier(f"access_{session_id}"),
            refresh_token_identifier=make_provider("reauth_isr_")
            .parse(fixed_token(f"refresh_{session_id}"))
            .identifier,
            refresh_token_verifier=await fixed_verifier(f"refresh_{session_id}"),
            replaced_by_id=session_id + 1 if session_id < 3 else None,
        )
        for session_id in range(1, 4)
    ]
    async with session_engine.begin() as connection:
        for member in family:
            values = dataclasses.asdict(member)
            del values["id"]
            result = await connection.execute(
                insert(identity_session_table).values(**values)
            )
            assert result.inserted_primary_key is not None
            assert result.inserted_primary_key[0] == member.id
    return family


@pytest.mark.anyio
class TestIdentitySessionIssue:
    async def test_returns_persisted_session(
        self, identity_session_service: SQLAlchemyIdentitySessionService
    ) -> None:
        started_at = get_current_timestamp()

        token, refresh_token, session = await identity_session_service.issue(
            1, amr=[AuthenticationMethodReference.PWD]
        )

        assert token.startswith("reauth_is_")
        assert session.id is not None
        assert session.family_id == session.id
        assert session.identity_id == 1
        assert session.amr == [AuthenticationMethodReference.PWD]
        assert session.context is None
        assert refresh_token is None
        assert session.refresh_token_identifier is None
        assert session.refresh_token_expires_at is None
        assert (
            started_at + 86400 <= session.expires_at <= get_current_timestamp() + 86400
        )
        assert (
            session.token_identifier
            == identity_session_service.token_provider.parse(token).identifier
        )
        assert (
            await identity_session_service.get_by_token_identifier(
                session.token_identifier
            )
            == session
        )

    async def test_with_context(
        self, identity_session_service: SQLAlchemyIdentitySessionService
    ) -> None:
        _, _, session = await identity_session_service.issue(
            1, amr=[AuthenticationMethodReference.PWD], device="laptop"
        )

        stored = await identity_session_service.get_by_token_identifier(
            session.token_identifier
        )
        assert stored is not None
        assert stored.context == {"device": "laptop"}

    async def test_with_refresh_token(
        self, identity_session_service: SQLAlchemyIdentitySessionService
    ) -> None:
        started_at = get_current_timestamp()

        token, refresh_token, session = await identity_session_service.issue(
            1, amr=[AuthenticationMethodReference.PWD], refresh_token=True
        )

        assert refresh_token is not None
        assert refresh_token.startswith("reauth_isr_")
        assert refresh_token != token
        assert session.refresh_token_identifier is not None
        assert (
            session.refresh_token_identifier
            == identity_session_service.refresh_token_provider.parse(
                refresh_token
            ).identifier
        )
        assert session.refresh_token_expires_at is not None
        assert (
            started_at + 2592000
            <= session.refresh_token_expires_at
            <= get_current_timestamp() + 2592000
        )
        assert session.expires_at < session.refresh_token_expires_at
        assert (
            await identity_session_service.get_by_refresh_token_identifier_for_update(
                session.refresh_token_identifier
            )
            == session
        )

    async def test_custom_prefixes_and_lifetimes(
        self, sqlalchemy_connection: AsyncConnection
    ) -> None:
        service = SQLAlchemyIdentitySessionService(
            connection=sqlalchemy_connection,
            table=identity_session_table,
            token_provider=make_provider("custom_"),
            refresh_token_provider=make_provider("custom_refresh_"),
            default_lifetime=datetime.timedelta(hours=1),
            default_refresh_token_lifetime=datetime.timedelta(days=1),
        )
        started_at = get_current_timestamp()

        token, refresh_token, session = await service.issue(
            1, amr=[AuthenticationMethodReference.PWD], refresh_token=True
        )

        assert token.startswith("custom_")
        assert refresh_token is not None and refresh_token.startswith("custom_refresh_")
        assert started_at + 3600 <= session.expires_at <= get_current_timestamp() + 3600
        assert session.refresh_token_expires_at is not None
        assert (
            started_at + 86400
            <= session.refresh_token_expires_at
            <= get_current_timestamp() + 86400
        )

    @pytest.mark.parametrize(
        ("lifetime", "refresh_token_lifetime", "access_seconds", "refresh_seconds"),
        [
            (datetime.timedelta(minutes=15), None, 900, 2592000),
            (None, datetime.timedelta(hours=2), 7200, 7200),
            (datetime.timedelta(0), None, 0, 2592000),
            (None, datetime.timedelta(0), 0, 0),
        ],
    )
    async def test_lifetime_overrides(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        monkeypatch: pytest.MonkeyPatch,
        lifetime: datetime.timedelta | None,
        refresh_token_lifetime: datetime.timedelta | None,
        access_seconds: int,
        refresh_seconds: int,
    ) -> None:
        now = get_current_timestamp()
        monkeypatch.setattr(
            "reauth.identity_session.get_current_timestamp", lambda: now
        )

        _, _, session = await identity_session_service.issue(
            1,
            amr=[],
            refresh_token=True,
            lifetime=lifetime,
            refresh_token_lifetime=refresh_token_lifetime,
        )
        _, _, default_session = await identity_session_service.issue(
            1, amr=[], refresh_token=True
        )

        assert session.expires_at == now + access_seconds
        assert session.refresh_token_expires_at == now + refresh_seconds
        assert session.context is None
        assert default_session.expires_at == now + 86400
        assert default_session.refresh_token_expires_at == now + 2592000

    @pytest.mark.parametrize(
        ("lifetime", "access_seconds"),
        [
            (None, 3600),
            (datetime.timedelta(minutes=30), 1800),
            (datetime.timedelta(hours=2), 3600),
        ],
    )
    async def test_issued_deadline_caps_refresh(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        monkeypatch: pytest.MonkeyPatch,
        lifetime: datetime.timedelta | None,
        access_seconds: int,
    ) -> None:
        now = get_current_timestamp()
        monkeypatch.setattr(
            "reauth.identity_session.get_current_timestamp", lambda: now
        )
        _, refresh_token, session = await identity_session_service.issue(
            1,
            amr=[],
            refresh_token=True,
            lifetime=datetime.timedelta(minutes=15),
            refresh_token_lifetime=datetime.timedelta(hours=2),
        )
        assert refresh_token is not None
        assert session.expires_at == now + 900
        deadline = now + 7200
        assert session.refresh_token_expires_at == deadline

        now += 3600
        _, _, replacement = await identity_session_service.refresh(
            refresh_token, lifetime=lifetime
        )

        assert replacement.refresh_token_expires_at == deadline
        assert replacement.expires_at == now + access_seconds


@pytest.mark.anyio
class TestIdentitySessionValidate:
    @pytest.mark.parametrize(
        "token", ["unknown_token", "invalid_é", fixed_token("refresh_token")]
    )
    async def test_invalid_token(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
        token: str,
    ) -> None:
        await store_session(identity_session_service.connection, session)

        with pytest.raises(InvalidSessionTokenException):
            await identity_session_service.validate(token)

    @pytest.mark.parametrize("state", [{"revoked_at": 0}, {"replaced_by_id": 2}])
    async def test_inactive_session(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
        state: dict[str, int],
    ) -> None:
        await store_session(
            identity_session_service.connection, dataclasses.replace(session, **state)
        )

        with pytest.raises(InvalidSessionTokenException):
            await identity_session_service.validate(fixed_token("access_token"))

    async def test_expired_session(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        session.expires_at = 0
        await store_session(identity_session_service.connection, session)

        with pytest.raises(ExpiredSessionException):
            await identity_session_service.validate(fixed_token("access_token"))

    async def test_valid_session(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        await store_session(identity_session_service.connection, session)
        session.family_id = session.id

        validated = await identity_session_service.validate(fixed_token("access_token"))

        assert validated == session

    @pytest.mark.parametrize("root_state", [{"revoked_at": 123}, {"family_id": 999}])
    async def test_validation_rejects_unavailable_root(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session_family: list[IdentitySession],
        root_state: dict[str, int],
    ) -> None:
        await identity_session_service.connection.execute(
            update(identity_session_table)
            .where(identity_session_table.c.id == session_family[0].id)
            .values(**root_state)
        )
        with pytest.raises(InvalidSessionTokenException):
            await identity_session_service.validate(fixed_token("access_3"))

    async def test_validation_allows_concurrent_validation_and_revocation(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session_engine: AsyncEngine,
        session_family: list[IdentitySession],
    ) -> None:
        if session_engine.dialect.name == "sqlite":
            pytest.skip("SQLite does not support SELECT FOR UPDATE")
        token = fixed_token("access_3")
        assert await identity_session_service.validate(token) == session_family[-1]
        with anyio.fail_after(5):
            async with session_engine.begin() as second:
                service = make_service(second)
                assert await service.validate(token) == session_family[-1]
                await service.revoke(token)
        async with session_engine.begin() as observer:
            with pytest.raises(InvalidSessionTokenException):
                await make_service(observer).validate(token)

    async def test_verifier_upgrade_verifies_once(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        await store_session(identity_session_service.connection, session)
        provider = make_rotated_provider()
        identity_session_service.token_provider = provider
        token = fixed_token("access_token")
        secret = provider.parse(token).secret
        expected = await provider.verifier.create(secret)
        with patch.object(
            provider, "verify_and_update", wraps=provider.verify_and_update
        ) as verify:
            validated = await identity_session_service.validate(token)
        verify.assert_awaited_once_with(secret, session.token_verifier)
        assert validated.token_verifier == expected
        assert (
            await identity_session_service.get_by_token_identifier(
                session.token_identifier
            )
            == validated
        )

    @pytest.mark.parametrize(
        "change", ["revoked", "replaced", "expired", "upgraded", "different_secret"]
    )
    async def test_verifier_upgrade_rechecks_current_session(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session_engine: AsyncEngine,
        session_family: list[IdentitySession],
        change: str,
    ) -> None:
        if session_engine.dialect.name == "sqlite":
            pytest.skip("SQLite does not support SELECT FOR UPDATE")
        access_token = fixed_token(f"access_{session_family[-1].id}")
        provider = make_rotated_provider()
        service = identity_session_service
        service.token_provider = provider
        lock = service.get_by_token_identifier_for_update

        async def change_then_lock(identifier: str) -> IdentitySession | None:
            async with session_engine.begin() as second:
                if change == "upgraded":
                    other = make_service(second)
                    other.token_provider = make_rotated_provider()
                    await other.validate(access_token)
                else:
                    if change == "different_secret":
                        verifier = await provider.verifier.create("different")
                        values = {"token_verifier": verifier}
                    else:
                        values = {
                            "revoked": {"revoked_at": 123},
                            "replaced": {"replaced_by_id": 44},
                            "expired": {"expires_at": 0},
                        }[change]
                    await second.execute(
                        update(identity_session_table)
                        .where(identity_session_table.c.token_identifier == identifier)
                        .values(**values)
                    )
            return await lock(identifier)

        with (
            anyio.fail_after(5),
            patch.object(
                service, "get_by_token_identifier_for_update", change_then_lock
            ),
            patch.object(
                provider, "verify_and_update", wraps=provider.verify_and_update
            ) as verify,
            patch.object(service, "update_verifier") as update_verifier,
        ):
            if change == "upgraded":
                validated = await service.validate(access_token)
                assert validated.token_verifier == await provider.verifier.create(
                    provider.parse(access_token).secret
                )
            elif change == "expired":
                with pytest.raises(ExpiredSessionException):
                    await service.validate(access_token)
            else:
                with pytest.raises(InvalidSessionTokenException):
                    await service.validate(access_token)
            assert verify.await_count == (2 if change == "different_secret" else 1)
            update_verifier.assert_not_awaited()


@pytest.mark.anyio
class TestIdentitySessionRefresh:
    async def test_replaces_expired_access_session(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        session.expires_at = 0
        await store_session(identity_session_service.connection, session)

        token, refresh_token, refreshed = await identity_session_service.refresh(
            fixed_token("refresh_token")
        )

        assert refreshed.id != session.id
        assert refreshed.family_id == session.id
        assert refreshed.identity_id == session.identity_id
        assert refreshed.amr == session.amr
        assert refreshed.context == session.context
        assert refreshed.refresh_token_expires_at == session.refresh_token_expires_at
        assert refreshed.expires_at == session.refresh_token_expires_at
        assert (
            refreshed.token_identifier
            == identity_session_service.token_provider.parse(token).identifier
        )
        assert refreshed.token_identifier != session.token_identifier
        assert refresh_token is not None and refresh_token.startswith("reauth_isr_")
        assert (
            refreshed.refresh_token_identifier
            == identity_session_service.refresh_token_provider.parse(
                refresh_token
            ).identifier
        )
        assert refreshed.refresh_token_identifier != session.refresh_token_identifier
        assert (
            await identity_session_service.get_by_token_identifier(
                refreshed.token_identifier
            )
            == refreshed
        )
        previous = await identity_session_service.get_by_token_identifier(
            session.token_identifier
        )
        assert previous is not None
        assert previous.replaced_by_id == refreshed.id
        assert previous.refresh_token_identifier == session.refresh_token_identifier

    async def test_preserves_deadline_across_generations(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session_family: list[IdentitySession],
    ) -> None:
        identity_session_service.default_lifetime = datetime.timedelta(minutes=15)
        started_at = get_current_timestamp()

        _, _, refreshed = await identity_session_service.refresh(
            fixed_token("refresh_3")
        )

        assert refreshed.family_id == session_family[0].id
        assert (
            refreshed.refresh_token_expires_at
            == session_family[0].refresh_token_expires_at
        )
        assert started_at + 900 <= refreshed.expires_at <= get_current_timestamp() + 900

    async def test_without_new_refresh_token(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        await store_session(identity_session_service.connection, session)

        _, refresh_token, refreshed = await identity_session_service.refresh(
            fixed_token("refresh_token"), refresh_token=False
        )

        assert refresh_token is None
        assert refreshed.refresh_token_identifier is None
        assert refreshed.refresh_token_expires_at is None
        assert refreshed.expires_at == session.refresh_token_expires_at
        assert refreshed.family_id == session.id
        assert (
            await identity_session_service.get_by_token_identifier(
                refreshed.token_identifier
            )
            == refreshed
        )
        previous = await identity_session_service.get_by_token_identifier(
            session.token_identifier
        )
        assert previous is not None and previous.replaced_by_id == refreshed.id

    @pytest.mark.parametrize(
        "token", ["unknown_token", "invalid_é", fixed_token("access_token")]
    )
    async def test_invalid_token(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
        token: str,
    ) -> None:
        await store_session(identity_session_service.connection, session)

        with pytest.raises(InvalidRefreshTokenException):
            await identity_session_service.refresh(token)

    async def test_revoked_session(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        session.revoked_at = 0
        await store_session(identity_session_service.connection, session)

        with pytest.raises(InvalidRefreshTokenException):
            await identity_session_service.refresh(fixed_token("refresh_token"))

    async def test_expired_refresh_token(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        session.refresh_token_expires_at = 0
        await store_session(identity_session_service.connection, session)

        with pytest.raises(ExpiredRefreshTokenException):
            await identity_session_service.refresh(fixed_token("refresh_token"))

    @pytest.mark.parametrize("final_refresh_token", [True, False])
    async def test_reuse_revokes_entire_family(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session_family: list[IdentitySession],
        sqlalchemy_connection: AsyncConnection,
        final_refresh_token: bool,
    ) -> None:
        if not final_refresh_token:
            await sqlalchemy_connection.execute(
                update(identity_session_table)
                .where(identity_session_table.c.id == 3)
                .values(refresh_token_identifier=None, refresh_token_expires_at=None)
            )

        with pytest.raises(ReusedRefreshTokenException):
            await identity_session_service.refresh(fixed_token("refresh_1"))

        for member in session_family:
            stored = await identity_session_service.get_by_token_identifier_for_update(
                member.token_identifier
            )
            assert stored is not None and stored.revoked_at is not None


@pytest.mark.anyio
class TestIdentitySessionRevoke:
    @pytest.mark.parametrize(
        "token",
        [
            fixed_token("access_1"),
            fixed_token("refresh_1"),
            fixed_token("access_3"),
            fixed_token("refresh_3"),
        ],
    )
    async def test_revokes_family_using_either_token(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session_family: list[IdentitySession],
        token: str,
    ) -> None:
        await identity_session_service.revoke(token)

        for member in session_family:
            stored = await identity_session_service.get_by_token_identifier_for_update(
                member.token_identifier
            )
            assert stored is not None and stored.revoked_at is not None
            assert stored.refresh_token_identifier == member.refresh_token_identifier
            assert stored.replaced_by_id == member.replaced_by_id

    async def test_expired_token_and_independent_family(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session_family: list[IdentitySession],
        session: IdentitySession,
    ) -> None:
        session.expires_at = 0
        session.refresh_token_identifier = None
        session.refresh_token_expires_at = None
        await store_session(identity_session_service.connection, session)

        await identity_session_service.revoke(fixed_token("access_token"))

        stored = await identity_session_service.get_by_token_identifier_for_update(
            session.token_identifier
        )
        assert stored is not None and stored.revoked_at is not None
        for member in session_family:
            stored = await identity_session_service.get_by_token_identifier(
                member.token_identifier
            )
            assert stored is not None and stored.revoked_at is None

    @pytest.mark.parametrize("token", ["unknown_token", "invalid_é"])
    async def test_unknown_token(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        token: str,
    ) -> None:
        await identity_session_service.revoke(token)

    async def test_already_revoked_family(
        self,
        identity_session_service: SQLAlchemyIdentitySessionService,
        session: IdentitySession,
    ) -> None:
        session.revoked_at = 123
        await store_session(identity_session_service.connection, session)

        await identity_session_service.revoke(fixed_token("access_token"))

        stored = await identity_session_service.get_by_token_identifier_for_update(
            session.token_identifier
        )
        assert stored is not None and stored.revoked_at == 123
