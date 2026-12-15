# Agent Instructions

This document provides essential guidance for AI agents contributing to Reauth. Imagine this file as a new joiner to the team who needs to understand the coding standards, practices, and conventions used in this repository.

## General Guidelines

- Do not add comments to the code unless necessary. The code should be self-explanatory.
- Use meaningful variable and function names.
- Follow good practices and code conventions.
- Make sure that all the new code is maintainable and follows the SOLID principles.
- Do not modify unrelated code to the task or issue you are working on.
- The library is not yet stable and not widely used in production, so breaking changes are encouraged if they are justified by a significant improvement in design, security, or maintainability. Always favor the best design and security practices, even if it means introducing breaking changes.

### Changelog

Add a short entry under `Unreleased` in `CHANGELOG.md` for meaningful user-facing changes or additions. Include any steps callers need to take for breaking changes.

### Linting and testing

The project needs to be linted and type-checked. To do so, run:

```bash
just lint
```

Tests are located in the `tests/` directory. It uses `pytest` for testing. To run the tests, use:

```bash
just test
```

Always privilege the `just` commands as described above to check your work. **Don't run manual linting or testing commands without being asked to do so.**

### Running Python commands

The project uses `uv` for environment and dependency management. To run Python commands, use:

```bash
uv run python <your_command_here>
```

### AI Review

Before opening a pull request, run the AI review to check for potential issues and improvements. Pass the pull request's base branch:

```bash
just ai-review main
```

For a stacked pull request, replace `main` with the previous branch in the stack to review only the current layer's changes.

It can take a few minutes to complete. Once you get results, review the suggestions:

- If the suggestion is invalid or concerns an agreed-upon design decision, you can ignore it.
- If the suggestion is valid, report it to the user before making any change.

## Logging

The library has a built-in OWASP-compliant logging infrastructure. Use it for security-relevant events.

**Infrastructure:**
`reauth/logging.py` with NullHandler (disabled by default, no warnings). Get logger via:

```python
from reauth.logging import get_logger

logger = get_logger(__name__)
```

**Levels:**

- DEBUG: method entry/attempt
- INFO: success events (session created, TOTP enabled)
- WARNING: auth failures (invalid code/token), validation errors (not enrolled/enabled)

**Add logging to:** authentication methods, session lifecycle, factor operations, authorization failures.

**NEVER log:** tokens, secrets, passwords, encryption keys, raw PII, database connection strings.

**PII handling:** Use `_hash_email(email)` (SHA-256) for correlation without exposing raw emails.

**Pattern:**

```python
logger.debug("Method called", extra={"safe": "data"})
try:
    # ... logic ...
    logger.info("Success", extra={"result": "data"})
except AuthException:
    logger.warning("Failed: reason", extra={"context": "data"})
    raise
```

**OWASP checklist:** auth successes/failures, session events, authorization failures, sensitive data excluded, PII handled, disabled by default.

## Data Persistence Pattern

When implementing abstract methods for data persistence (insert, update, delete), follow this consistent pattern:

**insert method:**

- Signature: `async def insert(self, model: ModelType) -> typing.Any`
- Receives the full data model containing data to persist
- Returns only the ID of the inserted record

**update method:**

- Signature: `async def update(self, model: ModelType) -> None`
- Receives the full data model containing data to persist
- Returns nothing

**delete method:**

- Signature: `async def delete(self, model: ModelType) -> None`
- Receives the full data model to delete
- Returns nothing

### Testing

- Annotate all parameters and return types in Python tests, fixtures, and test helpers, including parametrized inputs. Use `-> None` for tests that return nothing. The implicit `self` and `cls` parameters follow normal Python conventions.
- When testing a method, do not rely on other methods to prepare the initial state. Use fixtures or write directly to the test data storage instead.
- Leverage `dataclasses.asdict(model)` to easily dump dataclass instances for database operations
- Test behavior in the module that owns the logic, even when the test uses a database. Reserve `tests/integrations/` for adapter-specific behavior.

```python
# Example implementation
async def insert(self, enrollment: Enrollment) -> int:
    values = dataclasses.asdict(enrollment)
    if enrollment.id is None:
        del values["id"]
    result = await self.connection.execute(insert(table).values(**values))
    primary_key = result.inserted_primary_key
    assert primary_key is not None
    return primary_key[0]


async def update(self, enrollment: Enrollment) -> None:
    values = dataclasses.asdict(enrollment)
    del values["id"]
    await self.connection.execute(
        update(table).where(table.c.id == enrollment.id).values(**values)
    )


async def delete(self, enrollment: Enrollment) -> None:
    await self.connection.execute(delete(table).where(table.c.id == enrollment.id))
```

## Abstract Method Documentation

Every abstract method must include an `Abstract: Implementation contract` block in its docstring, after the standard `Args`, `Returns`, and `Raises` sections when present.

- Keep the summary and standard sections focused on the caller-facing API. Put requirements for concrete implementations in the contract block.
- Make each contract self-contained and specific to the method. Describe its inputs, effects, and guarantees without referring to other methods' contracts or prescribing a call chain.
- For persistence methods, document concurrency requirements where relevant: protected reads, protection lifetime, transaction ownership, atomicity, uniqueness, and lock ordering. Distinguish protection of existing records from coordination when no record exists.
- State who commits and rolls back. Use "Leave commit and rollback to the caller" for caller-owned transactions; explicitly document any requirement to commit before returning.
- Describe required guarantees rather than a particular database implementation. Mention mechanisms such as row locks only as examples where useful. Do not add concurrency requirements to methods that do not need them.

```python
    """
    Delete an enrollment from the persistent store.

    Args:
        enrollment: The enrollment to delete.

    Abstract: Implementation contract
        Delete the supplied enrollment by ID in the transaction that protects
        the record. Retain that protection until the transaction ends.
        Leave commit and rollback to the caller.
    """
```

## SQLAlchemy integration

- Put adapters in `reauth.integrations.sqlalchemy`. Use generic SQLAlchemy Core constructs and return Reauth dataclasses.
- Use [the authentication-session adapter](reauth/integrations/sqlalchemy/authentication_session.py) as a reference; follow each abstract method's locking, uniqueness, and atomicity contract.
- Accept an application-owned table and connection with an active transaction. Leave commit and rollback to the caller, retaining protection until the transaction ends.
- Derive integration exceptions from `ReauthSQLAlchemyException`; raise `MissingTransactionException` when no transaction is active.
- Support generated IDs and extra application columns: omit unset IDs on insert, exclude IDs from updates, and select only Reauth fields. Prefer `inserted_primary_key` over `.returning()` for portability.
- Use savepoints for recoverable insert failures. Translate generated token identifier collisions without masking unrelated integrity errors or aborting the caller's transaction.
- Accepted trade-off: after an integrity error, adapters may use a diagnostic lookup to classify a token identifier collision. If the proposed identifier already exists, an unrelated constraint failure may be reported as `TokenIdentifierCollision`. This ambiguity is accepted; do not add backend-specific constraint inspection or flag it as a review finding. When no conflicting identifier is found, propagate the original error.
- Do not recover from concurrent enrollment races. Keep ordinary already-enrolled prechecks and database uniqueness constraints, but let enrollment integrity errors propagate. Do not add enrollment collision exceptions, diagnostic queries, or recovery savepoints; callers own rollback after a failed insert.
- Reuse the shared `sqlalchemy_integration_engine` fixture and run `just test-db` for PostgreSQL, MySQL, and SQLite. SQLite requires `autocommit=False`; functional tests do not prove row-lock guarantees.

## Conventions

- In the library code (not tests), use absolute imports within the `reauth` package (e.g., `from reauth.factors.base import FactorBase`).
- Use fully qualified imports for standard library (e.g., `import datetime`/`datetime.datetime.now`, `import abc`/`abc.ABC`).
- Use fully qualified import for typing (e.g., `import typing`/`typing.Any`).
- When you need an email address to add in tests, use `reauth@example.com`.

## Committing

**Never proactively commit without being asked to do so.**

If you are asked to commit, make sure to:

- Always check the unstaged changes before committing. Developers usually polish the code after the AI agent has done its part, and there might be some changes you need to be aware of.
- Always prefix your message with the area of the codebase you are modifying (close to the module hierarchy), followed by a colon and a brief description of the change. For example: `factors/totp: Add support for HMAC-SHA-256`, `authentication_session: Refactor session management logic`
