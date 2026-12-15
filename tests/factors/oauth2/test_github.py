import httpx
import pytest

from reauth.factors.oauth2.base import (
    OAuth2Enrollment,
    OAuth2InvalidGrantException,
    OAuth2TokenException,
    OAuth2TokenExchangeException,
)
from reauth.factors.oauth2.github import GitHubOAuth2Factor
from reauth.factors.oauth2.state import OAuth2State

from .conftest import SQLAlchemyOAuth2StateService


class _GitHubFactor(GitHubOAuth2Factor):
    async def insert(self, enrollment: OAuth2Enrollment) -> int:
        raise NotImplementedError()

    async def update(self, enrollment: OAuth2Enrollment) -> None:
        raise NotImplementedError()

    async def get_enrollment_by_provider_and_account(
        self, provider: str, account_id: str
    ) -> OAuth2Enrollment | None:
        raise NotImplementedError()

    async def get_enrollment(self, identity_id: int) -> OAuth2Enrollment | None:
        raise NotImplementedError()


@pytest.fixture
def github_factor(oauth2_state_service: SQLAlchemyOAuth2StateService) -> _GitHubFactor:
    return _GitHubFactor(
        client_id="github-client-id",
        client_secret="github-client-secret",
        state_service=oauth2_state_service,
    )


@pytest.mark.anyio
class TestGitHubFactorGetRequestAuthentication:
    """Tests for GitHubOAuth2Factor.get_request_authentication()."""

    async def test_returns_credentials_in_body(
        self, github_factor: _GitHubFactor
    ) -> None:
        """GitHub authenticates with client_id/client_secret in the request body."""
        headers, body = await github_factor.get_request_authentication(
            token_endpoint=GitHubOAuth2Factor.TOKEN_ENDPOINT
        )

        assert headers == {}
        assert body == {
            "client_id": "github-client-id",
            "client_secret": "github-client-secret",
        }


@pytest.mark.anyio
class TestGitHubFactorExchangeCode:
    @pytest.mark.parametrize(
        ("token_fields", "expires_at", "refresh_token", "refresh_token_expires_at"),
        [
            ({}, None, None, None),
            (
                {
                    "expires_in": 3600,
                    "refresh_token": "refresh-token",
                    "refresh_token_expires_in": 7200,
                },
                4600,
                "refresh-token",
                8200,
            ),
        ],
    )
    async def test_exchanges_token(
        self,
        github_factor: _GitHubFactor,
        state_data: tuple[str, OAuth2State],
        monkeypatch: pytest.MonkeyPatch,
        token_fields: dict[str, str | int],
        expires_at: int | None,
        refresh_token: str | None,
        refresh_token_expires_at: int | None,
    ) -> None:
        def handle_request(request: httpx.Request) -> httpx.Response:
            if request.url == github_factor.TOKEN_ENDPOINT:
                return httpx.Response(
                    200, json={"access_token": "access-token", **token_fields}
                )
            assert request.url == github_factor.PROFILE_ENDPOINT
            assert request.headers["Authorization"] == "Bearer access-token"
            return httpx.Response(200, json={"id": 42})

        monkeypatch.setattr(
            "reauth.factors.oauth2.github.get_current_timestamp", lambda: 1000
        )
        _, state = state_data
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handle_request)
        ) as client:
            monkeypatch.setattr(github_factor, "_get_client", lambda: client)
            result = await github_factor.exchange_code(
                code="test-code", redirect_uri=state.redirect_uri, state=state
            )

        assert result.account_id == "42"
        assert result.access_token == "access-token"
        assert result.expires_at == expires_at
        assert result.refresh_token == refresh_token
        assert result.refresh_token_expires_at == refresh_token_expires_at

    @pytest.mark.parametrize(
        ("response", "exception"),
        [
            (httpx.Response(200, text="invalid JSON"), OAuth2TokenExchangeException),
            (httpx.Response(200, json=[]), OAuth2TokenExchangeException),
            (httpx.Response(200, json={}), OAuth2TokenExchangeException),
            (
                httpx.Response(500, json={"access_token": "access-token"}),
                OAuth2TokenExchangeException,
            ),
            (
                httpx.Response(200, json={"error": "bad_verification_code"}),
                OAuth2TokenExchangeException,
            ),
            (
                httpx.Response(200, json={"error": "invalid_grant"}),
                OAuth2InvalidGrantException,
            ),
            (
                httpx.Response(400, json={"error": "invalid_grant"}),
                OAuth2InvalidGrantException,
            ),
        ]
        + [
            (
                httpx.Response(
                    200, json={"access_token": "access-token", field: value}
                ),
                OAuth2TokenExchangeException,
            )
            for field in ("expires_in", "refresh_token_expires_in")
            for value in (None, "3600", True)
        ],
    )
    async def test_rejects_token_response(
        self,
        github_factor: _GitHubFactor,
        state_data: tuple[str, OAuth2State],
        monkeypatch: pytest.MonkeyPatch,
        response: httpx.Response,
        exception: type[OAuth2TokenException],
    ) -> None:
        def handle_request(request: httpx.Request) -> httpx.Response:
            assert request.url == github_factor.TOKEN_ENDPOINT
            return response

        _, state = state_data
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handle_request)
        ) as client:
            monkeypatch.setattr(github_factor, "_get_client", lambda: client)
            with pytest.raises(exception) as exc_info:
                await github_factor.exchange_code(
                    code="test-code", redirect_uri=state.redirect_uri, state=state
                )

        assert exc_info.value.state is state

    async def test_profile_error(
        self,
        github_factor: _GitHubFactor,
        state_data: tuple[str, OAuth2State],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def handle_request(request: httpx.Request) -> httpx.Response:
            if request.url == github_factor.TOKEN_ENDPOINT:
                return httpx.Response(200, json={"access_token": "access-token"})
            assert request.url == github_factor.PROFILE_ENDPOINT
            return httpx.Response(401)

        _, state = state_data
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handle_request)
        ) as client:
            monkeypatch.setattr(github_factor, "_get_client", lambda: client)
            with pytest.raises(OAuth2TokenExchangeException) as exc_info:
                await github_factor.exchange_code(
                    code="test-code", redirect_uri=state.redirect_uri, state=state
                )

        assert exc_info.value.state is state
