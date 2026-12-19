import abc
import collections.abc
import dataclasses
import datetime
import typing

from reauth.amr import AuthenticationMethodReference
from reauth.exceptions import ReauthException
from reauth.factors import FactorBase
from reauth.logging import get_logger
from reauth.timestamp import get_current_timestamp
from reauth.tokens import (
    InvalidTokenException,
    TokenGenerationException,
    TokenIdentifierCollision,
    TokenProvider,
)

logger = get_logger(__name__)


@dataclasses.dataclass
class AuthenticationSession:
    id: typing.Any | None
    token_identifier: str
    token_verifier: str
    expires_at: int
    identity_id: typing.Any | None
    step: int = 0
    amr: list[AuthenticationMethodReference] = dataclasses.field(default_factory=list)
    used_factors: list[str] = dataclasses.field(default_factory=list)
    context: dict[str, typing.Any] | None = None

    def is_expired(self) -> bool:
        """
        Check if the session has expired.

        Returns:
            True if the session has expired, False otherwise.
        """
        return get_current_timestamp() >= self.expires_at


type _PolicyResolver = collections.abc.Callable[
    [AuthenticationSession], collections.abc.Awaitable[Policy]
]
type Policy = (
    FactorBase[typing.Any] | Sequence | AnyOf | Skip | IfEnrolled | _PolicyResolver
)


@dataclasses.dataclass(frozen=True)
class _PolicyGroup:
    policies: tuple[Policy, ...]

    def __init__(self, first: Policy, /, *others: Policy) -> None:
        """Group one or more policies in the order supplied.

        Args:
            first: The required first child policy.
            *others: Additional child policies.
        """
        object.__setattr__(self, "policies", (first, *others))


class Sequence(_PolicyGroup):
    """Require every child policy in order."""


class AnyOf(_PolicyGroup):
    """Require any one of the child policies."""


@dataclasses.dataclass(frozen=True)
class Skip:
    """Satisfy a requirement without verifying a factor."""


@dataclasses.dataclass(frozen=True)
class IfEnrolled:
    """Require the whole policy if the identity is enrolled in any of its factors.

    Before the identity is known, the requirement remains in effect.
    """

    policy: Policy
    """The child policy whose factors determine enrollment eligibility."""


class AuthenticationSessionException(ReauthException):
    """Base exception for authentication session errors."""


class InvalidPolicyHistoryException(AuthenticationSessionException):
    """The recorded verifications do not match any path through the policy."""


class DuplicateFactorIdentifierException(AuthenticationSessionException):
    """Distinct factors in the policy share an identifier."""


@dataclasses.dataclass(frozen=True)
class Satisfied:
    """A complete policy path matched the entire verification history."""


@dataclasses.dataclass(frozen=True)
class Pending:
    """The session can continue with any of the listed factors."""

    factors: set[FactorBase[typing.Any]]


@dataclasses.dataclass(frozen=True)
class Unsatisfiable:
    """The policy requires another verification but no factor is available."""


type _History = tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class _Match:
    """A policy matched a prefix of the history, leaving the rest for its parent."""

    remaining: _History


@dataclasses.dataclass(frozen=True)
class _Candidate:
    """The next factor on a path that consumed all recorded verifications."""

    factor: FactorBase[typing.Any]


async def evaluate_policy(
    policy: Policy, session: AuthenticationSession
) -> Satisfied | Pending | Unsatisfiable:
    """Evaluate the policy against the session's ordered verification history.

    A complete match consumes the entire history and takes precedence over
    pending alternatives.

    Args:
        policy: The authentication requirements to evaluate.
        session: The authentication session, which is left unchanged.

    Returns:
        Whether the policy is satisfied, pending or unsatisfiable.

    Raises:
        InvalidPolicyHistoryException: No path matches the recorded verifications.
        DuplicateFactorIdentifierException: Different factors share an identifier.
    """  # noqa: DOC502
    logger.debug("Evaluating authentication policy", extra={"session_id": session.id})
    factors_by_identifier: dict[str, FactorBase[typing.Any]] = {}
    enrolled: dict[FactorBase[typing.Any], bool] = {}
    resolved: dict[int, Policy] = {}

    async def resolve(resolver: _PolicyResolver) -> Policy:
        key = id(resolver)
        if key not in resolved:
            resolved[key] = await resolver(session)
        return resolved[key]

    async def available(factor: FactorBase[typing.Any]) -> bool:
        if session.identity_id is None:
            return True
        if factor not in enrolled:
            enrolled[factor] = bool(await factor.get_enrollments(session.identity_id))
        return enrolled[factor]

    async def match(
        node: Policy, history: _History
    ) -> collections.abc.AsyncIterator[_Match | _Candidate]:
        """Match a policy against a prefix of the verification history.

        Yields:
            A `_Match` with the unconsumed history for each successful path,
            or a `_Candidate` when a path needs another verification.
            A mismatched path yields nothing.

        Raises:
            DuplicateFactorIdentifierException: Different factors share an identifier.
        """
        if isinstance(node, FactorBase):
            if factors_by_identifier.setdefault(node.identifier, node) is not node:
                raise DuplicateFactorIdentifierException()
            if not history:
                yield _Candidate(node)
            elif history[0] == node.identifier:
                yield _Match(history[1:])
            return

        if isinstance(node, Sequence):
            histories = {history}
            for child in node.policies:
                remaining: set[_History] = set()
                for branch in histories:
                    async for result in match(child, branch):
                        if isinstance(result, _Candidate):
                            yield result
                        else:
                            remaining.add(result.remaining)
                if not remaining:
                    return
                histories = remaining
            for branch in histories:
                yield _Match(branch)
            return

        if isinstance(node, AnyOf):
            for child in node.policies:
                async for result in match(child, history):
                    yield result
            return

        if isinstance(node, Skip):
            yield _Match(history)
            return

        if isinstance(node, IfEnrolled):
            child = node.policy
            if session.identity_id is not None and not await has_enrollment(child):
                yield _Match(history)
                return
        else:
            child = await resolve(node)
        async for result in match(child, history):
            yield result

    async def has_enrollment(node: Policy) -> bool:
        if isinstance(node, FactorBase):
            return await available(node)
        if isinstance(node, (Sequence, AnyOf)):
            for child in node.policies:
                if await has_enrollment(child):
                    return True
            return False
        if isinstance(node, Skip):
            return False
        if isinstance(node, IfEnrolled):
            return await has_enrollment(node.policy)
        return await has_enrollment(await resolve(node))

    candidates: list[FactorBase[typing.Any]] = []
    satisfied = False
    async for result in match(policy, tuple(session.used_factors)):
        if isinstance(result, _Candidate):
            candidates.append(result.factor)
        elif not result.remaining:
            satisfied = True

    if satisfied:
        return Satisfied()
    if not candidates:
        logger.warning(
            "Invalid authentication policy history", extra={"session_id": session.id}
        )
        raise InvalidPolicyHistoryException()
    pending = {factor for factor in candidates if await available(factor)}
    if not pending:
        logger.warning(
            "No eligible authentication factor", extra={"session_id": session.id}
        )
        return Unsatisfiable()
    return Pending(pending)


class InvalidSessionTokenException(AuthenticationSessionException):
    """Raised when a token is invalid or does not correspond to any session."""


class ExpiredSessionException(AuthenticationSessionException):
    """Raised when a session has expired."""


class UnavailableFactorException(AuthenticationSessionException):
    """Raised when trying to advance a session with a factor that is not available for the session."""


class IdentityMismatchException(AuthenticationSessionException):
    """Raised when trying to advance a session for a different identity."""


class IdentityNotAttachedException(AuthenticationSessionException):
    """Raised when trying to complete a session without an identity_id."""


class FactorsRemainingException(AuthenticationSessionException):
    """
    Raised when trying to complete a session with remaining factors.

    Attributes:
        factors: A set of the remaining factors instances.
    """

    def __init__(self, factors: set[FactorBase[typing.Any]]) -> None:
        self.factors = factors
        super().__init__("Cannot complete session: factors are remaining")


class AuthenticationSessionService(abc.ABC):
    """
    Abstract base class for managing authentication sessions.

    An authentication session represents a pre-auth state that can be used to
    authenticate a user, allowing to manage multi-factor authentication flows.
    """

    def __init__(
        self,
        *,
        token_provider: TokenProvider,
        factors: set[FactorBase[typing.Any]],
        lifetime: datetime.timedelta = datetime.timedelta(minutes=15),
    ) -> None:
        logger.debug(
            "AuthenticationSessionService initialized",
            extra={
                "lifetime_seconds": int(lifetime.total_seconds()),
                "factor_count": len(factors),
            },
        )
        self.token_provider = token_provider
        self.factors = factors
        self.lifetime = lifetime

    async def start(self, **context: typing.Any) -> tuple[str, AuthenticationSession]:
        """
        Start a fresh authentication session.

        Args:
            **context: Optional keyword arguments for any additional data to store with
                the session (e.g., return_to="https://example.com/dashboard").

        Returns:
            A tuple of (token, AuthenticationSession instance).

        Raises:
            TokenGenerationException: If credential generation repeatedly collides.
        """
        logger.debug("Authentication session start attempted")
        generated = await self.token_provider.generate()
        authentication_session = AuthenticationSession(
            id=None,
            token_identifier=generated.identifier,
            token_verifier=generated.verifier,
            expires_at=get_current_timestamp() + int(self.lifetime.total_seconds()),
            identity_id=None,
            context=context or None,
        )
        for attempt in range(3):
            try:
                authentication_session.id = await self.insert(authentication_session)
                break
            except TokenIdentifierCollision as error:
                if attempt == 2:
                    raise TokenGenerationException() from error
                generated = await self.token_provider.generate()
                authentication_session.token_identifier = generated.identifier
                authentication_session.token_verifier = generated.verifier
        logger.info(
            "Session created",
            extra={
                "session_id": authentication_session.id,
                "expires_at": authentication_session.expires_at,
            },
        )
        return generated.token, authentication_session

    async def validate(self, token: str) -> AuthenticationSession:
        """
        Validate a token and return the corresponding authentication session.

        Args:
            token: The token to validate.

        Returns:
            The corresponding AuthenticationSession instance.

        Raises:
            InvalidSessionTokenException: If the token is invalid or does not correspond to any session.
            ExpiredSessionException: If the session corresponding to the token has expired.
        """
        logger.debug("Token validation attempted")
        try:
            parts = self.token_provider.parse(token)
        except InvalidTokenException:
            logger.warning("Malformed token provided")
            raise InvalidSessionTokenException() from None
        authentication_session = await self.get_by_token_identifier(parts.identifier)
        if authentication_session is None:
            logger.warning("Invalid token provided")
            raise InvalidSessionTokenException()
        valid, replacement = await self.token_provider.verify_and_update(
            parts.secret, authentication_session.token_verifier
        )
        if not valid:
            logger.warning("Invalid token secret provided")
            raise InvalidSessionTokenException()
        if authentication_session.is_expired():
            logger.warning(
                "Session expired", extra={"session_id": authentication_session.id}
            )
            raise ExpiredSessionException()
        if replacement is not None:
            authentication_session.token_verifier = replacement
            await self.update(authentication_session)
        return authentication_session

    async def get_available_factors(
        self, authentication_session: AuthenticationSession
    ) -> set[FactorBase[typing.Any]]:
        """
        Get the set of available factors for a given authentication session.

        Args:
            authentication_session: The AuthenticationSession instance to get available factors for.

        Returns:
            A set of FactorBase instances representing the available factors for the session.
        """
        available: set[FactorBase[typing.Any]] = set()
        for factor in self.factors:
            # Already used?
            if factor.AMR in authentication_session.amr:
                continue
            # At current step?
            if factor.step != authentication_session.step:
                continue
            # Enrolled for the identity in the session (if any)?
            if authentication_session.identity_id is not None:
                factor_enrollments = await factor.get_enrollments(
                    authentication_session.identity_id
                )
                if not factor_enrollments:
                    continue
            available.add(factor)
        return available

    async def advance(
        self,
        token: str,
        identity_id: typing.Any,
        factor: FactorBase[typing.Any],
    ) -> AuthenticationSession:
        """
        Advance an authentication session by marking a factor as completed.

        The first completed factor attaches the identity to the session.
        Subsequent factors must belong to the same identity.

        Args:
            token: The authentication session token.
            identity_id: The ID of the identity that has completed the factor.
            factor: The FactorBase instance representing the factor that has been completed.

        Returns:
            The updated AuthenticationSession instance.

        Raises:
            InvalidSessionTokenException: If the token does not correspond to a session.
            ExpiredSessionException: If the session has expired.
            IdentityMismatchException: If the session is attached to a different identity.
            UnavailableFactorException: If the factor is not available for the session.
        """  # noqa: DOC502
        authentication_session = await self.validate(token)
        if (
            authentication_session.identity_id is not None
            and authentication_session.identity_id != identity_id
        ):
            logger.warning(
                "Session advance failed: identity mismatch",
                extra={"session_id": authentication_session.id},
            )
            raise IdentityMismatchException()

        available_factors = await self.get_available_factors(authentication_session)
        if factor not in available_factors:
            raise UnavailableFactorException()

        authentication_session.identity_id = identity_id
        authentication_session.amr.append(factor.AMR)
        authentication_session.used_factors.append(factor.identifier)
        previous_step = authentication_session.step
        authentication_session.step += factor.advance_by
        await self.update(authentication_session)

        logger.info(
            "Session advanced",
            extra={
                "session_id": authentication_session.id,
                "identity_id": identity_id,
                "factor_identifier": factor.identifier,
                "factor_amr": str(factor.AMR),
                "previous_step": previous_step,
                "advance_by": factor.advance_by,
                "step": authentication_session.step,
            },
        )
        return authentication_session

    async def complete(
        self, token: str
    ) -> tuple[typing.Any, list[AuthenticationMethodReference]]:
        """
        Complete an authentication session and return identity info.

        Loads and validates the session, checks that it is complete (identity
        attached, no factors remaining), deletes it, and returns the identity_id
        and AMR list.

        Args:
            token: The authentication session token.

        Returns:
            A tuple of (identity_id, amr) for creating a user session.

        Raises:
            InvalidSessionTokenException: If the token does not correspond to a session.
            ExpiredSessionException: If the session has expired.
            IdentityNotAttachedException: If no identity_id is attached to the session.
            FactorsRemainingException: If there are still available factors.
        """  # noqa: DOC502
        authentication_session = await self.validate(token)
        logger.debug(
            "Session completion attempted",
            extra={"session_id": authentication_session.id},
        )
        if authentication_session.identity_id is None:
            logger.warning(
                "Session completion failed: no identity",
                extra={"session_id": authentication_session.id},
            )
            raise IdentityNotAttachedException()

        available_factors = await self.get_available_factors(authentication_session)
        if available_factors:
            logger.warning(
                "Session completion failed: factors remaining",
                extra={
                    "session_id": authentication_session.id,
                    "remaining_count": len(available_factors),
                },
            )
            raise FactorsRemainingException(available_factors)

        await self.delete(authentication_session)
        logger.info(
            "Session completed",
            extra={
                "session_id": authentication_session.id,
                "identity_id": authentication_session.identity_id,
                "amr": [str(m) for m in authentication_session.amr],
            },
        )
        return authentication_session.identity_id, authentication_session.amr

    @abc.abstractmethod
    async def insert(self, authentication_session: AuthenticationSession) -> typing.Any:
        """
        Insert an authentication session into a persistent store.

        Args:
            authentication_session: The AuthenticationSession instance to insert.

        Returns:
            The ID of the inserted authentication session.

        Raises:
            TokenIdentifierCollision: If the identifier already exists in the store.

        Abstract: Implementation contract
            Persist the session, enforce identifier uniqueness and return the record
            ID. On identifier collision, raise TokenIdentifierCollision without
            persisting changes and leave the transaction usable for retry. Leave
            commit and rollback to the caller.
        """
        ...

    @abc.abstractmethod
    async def get_by_token_identifier(
        self, token_identifier: str
    ) -> AuthenticationSession | None:
        """
        Retrieve an authentication session by its token identifier from the persistent store.

        Args:
            token_identifier: The identifier of the token to look up.

        Returns:
            The corresponding AuthenticationSession instance, or None if not found.

        Abstract: Implementation contract
            Match the supplied token identifier and return the session protected from
            competing mutations until the caller's transaction ends. Acquire protection
            before reading. Include expired sessions without validating them. Leave
            commit and rollback to the caller.
        """
        ...

    @abc.abstractmethod
    async def update(self, authentication_session: AuthenticationSession) -> None:
        """
        Update an authentication session in the persistent store.

        Args:
            authentication_session: The AuthenticationSession instance to update.

        Abstract: Implementation contract
            Persist the supplied session's state using its record ID. Use the same
            transaction that protected the lookup, leaving commit and rollback to
            the caller.
        """
        ...

    @abc.abstractmethod
    async def delete(self, authentication_session: AuthenticationSession) -> None:
        """
        Delete an authentication session from the persistent store.

        Args:
            authentication_session: The AuthenticationSession instance to delete.

        Abstract: Implementation contract
            Delete the record identified by the supplied session's ID. Use the same
            transaction that protected the lookup, leaving commit and rollback to
            the caller.
        """
        ...
