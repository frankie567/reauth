# Set up an authenticator app with TOTP

Alice wants a second check when she signs in with her password. Her phone
and the application can independently calculate the same short-lived code
from a shared secret and the time. This is a [time-based one-time password](https://www.rfc-editor.org/rfc/rfc6238).

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/10_factors_totp) supplies the snippets below. Start with the [first sign-in flow](../first-sign-in.md) and add
`segno` with `uv add segno` to generate QR codes locally.

[Try the live example](https://reauth-example-10.fastapicloud.dev/sign-up).

## Run the example

--8<-- "examples/10_factors_totp/README.md:run"

## Require a code after enrollment

Add the [SQLAlchemy TOTP table](../../reference/integrations/sqlalchemy/totp.md)
to the application's metadata and use the same connection as the session.

<!-- fmt: off -->

```python title="database.py"
from reauth.integrations.sqlalchemy.totp import create_totp_enrollment_table

--8<-- "examples/10_factors_totp/database.py:enrollments"
```

<!-- fmt: on -->

<!-- fmt: off -->

```python title="auth.py"
from reauth.authentication_session import IfEnrolled, Sequence
from reauth.integrations.sqlalchemy.totp import SQLAlchemyTOTPFactor

from database import totp_enrollments

--8<-- "examples/10_factors_totp/auth.py:factors"
```

<!-- fmt: on -->

Put the password first so Reauth knows whose enrollment to check.
`IfEnrolled` skips the second step until the first code has been confirmed.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/10_factors_totp/auth.py:policy"
```

<!-- fmt: on -->

## Enroll and enable

Confirm the signed-in user's password before showing a new secret.
`enroll()` creates a disabled record. The provisioning URI includes the
account label, issuer, algorithm, code length, period and secret. Treat both
the QR image and manual setup key as credentials.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/10_factors_totp/main.py:enroll"
```

<!-- fmt: on -->

A valid first code proves Alice finished setup. `enable()` records that time
step as used. If she abandons setup instead, she can still sign in with her
password and start again.

## Verify a sign-in code

After the password succeeds, keep the short-lived authentication token in
an HTTP-only cookie while the policy requires TOTP. Read the identity from
that session, never from a hidden form field.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/10_factors_totp/main.py:sign-in-totp"
```

<!-- fmt: on -->

[Reauth](../../reference/factors/totp.md) checks a small window for clock
drift. It rejects time steps at or before the last accepted one. If Alice
just used a code, wait for the display to change before trying again.

!!! note "What changes with HOTP?"
    [HOTP](https://www.rfc-editor.org/rfc/rfc4226) uses a counter. The
    authenticator advances when the user requests a code. The server moves
    past the matched counter on success. Use a counter-based authenticator
    and a [separate HOTP table](../../reference/integrations/sqlalchemy/hotp.md).

    ```python
    from reauth.integrations.sqlalchemy.hotp import (
        SQLAlchemyHOTPFactor,
        create_hotp_enrollment_table,
    )

    hotp_enrollments = create_hotp_enrollment_table(metadata)
    ```

    Construct `SQLAlchemyHOTPFactor(connection, hotp_enrollments)` in the
    dependency. Use it in the policy and the same `enroll()`, `enable()`
    and `verify()` steps, catching HOTP exceptions. Provision a new secret.
    The `look_ahead` setting allows a bounded number of skipped counters.

## Remove an authenticator

Confirm the password, verify a fresh code and delete the returned enrollment in one transaction.
The next sign-in requires only the password. The current session still lists
the factors verified when it started.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/10_factors_totp/main.py:remove"
```

<!-- fmt: on -->

## What to change for production

Protect the shared secret at rest. The example stores it in plaintext.
Limit attempts, keep clocks synchronized and offer recovery before users
lose their device. The [MFA guide](../mfa.md) adds backup codes as another
way to satisfy the second step.
