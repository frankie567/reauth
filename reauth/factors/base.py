import abc
import typing

from reauth.logging import get_logger

logger = get_logger(__name__)


class FactorEnrollment(typing.Protocol):
    """
    Protocol for factor enrollment objects,
    which represent the state of an enrolled factor for a given identity.
    """

    id: typing.Any | None
    identity_id: typing.Any


class FactorBase[ENROLLMENT: FactorEnrollment](abc.ABC):
    """Base abstract class for all factor services."""

    def __init__(self, *, identifier: str) -> None:
        """
        Initialize the factor base.

        Args:
            identifier: A stable, unique identifier for this configured factor
                used in policies, session history and logs.
        """
        logger.debug("Factor initialized", extra={"identifier": identifier})
        self.identifier = identifier

    @abc.abstractmethod
    async def get_enrollments(self, identity_id: typing.Any) -> list[ENROLLMENT]:
        """
        Get the enrollments usable for authentication with this factor.

        Args:
            identity_id: The ID of the identity whose enrollments to get.

        Returns:
            The usable enrollments for the identity, or an empty list.

        Abstract: Implementation contract
            Scope the lookup to the requested identity and this configured factor.
            Acquire protection for matching records before reading and retain it
            until the transaction ends. Leave commit and rollback to the caller.
        """
        ...


class SingleEnrollmentFactorBase[ENROLLMENT: FactorEnrollment](FactorBase[ENROLLMENT]):
    """Base abstract class for factors with at most one enrollment per identity."""

    async def get_enrollments(self, identity_id: typing.Any) -> list[ENROLLMENT]:
        """Get the enrollments usable for authentication with this factor.

        Args:
            identity_id: The ID of the identity whose enrollment to get.

        Returns:
            A list with the usable enrollment, or an empty list.
        """
        enrollment = await self.get_enrollment(identity_id)
        return [] if enrollment is None else [enrollment]

    @abc.abstractmethod
    async def get_enrollment(self, identity_id: typing.Any) -> ENROLLMENT | None:
        """
        Get the enrollment usable for authentication with this factor.

        Args:
            identity_id: The ID of the identity whose enrollment to get.

        Returns:
            The usable enrollment for the identity, or None if there is none.

        Abstract: Implementation contract
            Scope the lookup to the requested identity and this configured factor.
            Acquire protection for a matching record before reading and retain it
            until the transaction ends. Leave commit and rollback to the caller.
        """
        ...
