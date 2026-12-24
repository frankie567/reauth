# Add multi-factor authentication

In the [first sign-in flow](first-sign-in.md), a valid password was enough to
sign in. Now Alice wants to protect her account with an authenticator app.
She still enters her password first. Then she enters a **time-based one-time
password (TOTP)** from the app. If she loses her phone, she can use a backup
code in its place.

The same application also needs to let new users sign in before they have set
up an authenticator. One **authentication policy** handles all three paths.

```mermaid
flowchart TD
    Password["Verify password"] --> Enrolled{"Any second factor enrolled?"}
    Enrolled -->|No| Complete["Complete sign-in"]
    Enrolled -->|Yes| Choice{"Choose an enrolled factor"}
    Choice --> TOTP["Verify authenticator code"]
    Choice --> Backup["Verify one backup code"]
    TOTP --> Complete
    Backup --> Complete
```

The runnable FastAPI application lives in
[`examples/02_mfa/`](https://github.com/frankie567/reauth/tree/main/examples/02_mfa).
The snippets below come directly from the example. It keeps the first example's
sign-up form, request-scoped SQLAlchemy transaction, cookie settings and
same-origin checks.

[Try the live example](https://reauth-example-02.fastapicloud.dev/sign-up)
with a test email address and a password you don't use elsewhere.

## Define the policy

Replace `policy=password_factor` with a policy built from
[`Sequence`, `IfEnrolled` and `AnyOf`](../reference/authentication_session.md).

<!-- fmt: off -->

```python title="auth.py — authentication sessions"
from reauth.authentication_session import AnyOf, IfEnrolled, Sequence

--8<-- "examples/02_mfa/auth.py:policy"
```

<!-- fmt: on -->

Read the policy from the outside in.

- **`Sequence`** requires each part in order. The password comes first, so
  Reauth knows whose enrollments to check before it offers a second factor.
- **`IfEnrolled`** checks whether the identity has an enrollment in **any**
  factor inside it. If there are none, the password completes the policy.
- **`AnyOf`** lets the user satisfy the second step with **one** of the
  enrolled factors. A backup code can take the place of the authenticator
  code. The password is still required.

The placement of `IfEnrolled` matters. Imagine Alice has enabled TOTP but has
never generated backup codes. If you wrote
`AnyOf(IfEnrolled(totp), IfEnrolled(backup_codes))`, the backup-code branch
would already be satisfied. Wrapping the **whole choice** in `IfEnrolled`
ensures Alice has to enter her authenticator code.

## Run the example

--8<-- "examples/02_mfa/README.md:run"

## Connect the factors

If you're extending the first application, keep its
[dependencies](first-sign-in.md#installation) and add `segno` to generate QR
codes locally. Both factors are included in Reauth.

=== "uv"

    ```bash
    uv add segno
    ```

=== "pip"

    ```bash
    pip install segno
    ```

Register two enrollment tables alongside the session tables. The example creates
them at startup using the same metadata.

<!-- fmt: off -->

```python title="database.py"
from reauth.integrations.sqlalchemy.backup_codes import create_backup_codes_enrollment_table
from reauth.integrations.sqlalchemy.totp import create_totp_enrollment_table

--8<-- "examples/02_mfa/database.py:enrollments"
```

<!-- fmt: on -->

The factors use the same connection as the authentication session service.
Extract the HMAC verifier from the first example's token provider so the
backup code factor can also store verifiers for its codes.

<!-- fmt: off -->

```python title="auth.py — factor dependencies"
from reauth.integrations.sqlalchemy.backup_codes import SQLAlchemyBackupCodesFactor
from reauth.integrations.sqlalchemy.totp import SQLAlchemyTOTPFactor

--8<-- "examples/02_mfa/auth.py:verifier"

--8<-- "examples/02_mfa/auth.py:factors"
```

<!-- fmt: on -->

## Enroll from the signed-in page

After sign-up, the application records the password Alice just set as her
first factor. Her new account has no second factor yet, so the policy is
satisfied and she goes straight to the signed-in page.

The account page uses `CurrentUser` from the first guide. It also shows the
`verified_factors` from the identity session. These describe **how this sign-in
happened**. Enabling TOTP changes what the next sign-in requires, while the
current session still shows `password`.

<!-- fmt: off -->

```python title="main.py — account page"
--8<-- "examples/02_mfa/main.py:account"
```

<!-- fmt: on -->

### Set up an authenticator app

After checking the current password, `enroll()` creates a **disabled**
[TOTP enrollment](../reference/factors/totp.md). The provisioning URI contains
the shared secret and settings the authenticator needs. The page shows a QR
code and a manual setup key.

Only `enable()` with a valid first code activates the enrollment. If Alice
closes the page halfway through, she can still sign in with her password and
restart setup. The policy ignores the unfinished enrollment.

<!-- fmt: off -->

```python title="main.py — set up and confirm TOTP"
--8<-- "examples/02_mfa/main.py:enroll"
```

<!-- fmt: on -->

### Generate backup codes

The account page now offers **Generate backup codes**. The route requires a fresh
authenticator code. Reauth records the time step used to enable TOTP, so Alice
must wait for the next code if she just finished setup.

[`backup_codes.enroll()`](../reference/factors/backup_codes.md) returns ten
plaintext codes and the stored enrollment. Display the codes in this response
only. Generating another set invalidates the previous one.

<!-- fmt: off -->

```python title="main.py — generate or replace backup codes"
--8<-- "examples/02_mfa/main.py:backup"
```

<!-- fmt: on -->

## Let the policy drive sign-in

### Verify the password

The password route starts an authentication session and saves **Remember me**
in its server-side context. After verifying the password, `advance()` attaches
the identity and records `"password"` in `verified_factors`. The updated
session tells the application what to do next.

| Alice's enrollments | `pending_factors` after the password | What the application shows |
| --- | --- | --- |
| No second factor, or setup unfinished | `None` | Signed-in page |
| TOTP enabled | `["totp"]` | Authenticator code form |
| TOTP enabled and backup codes generated | `["backup_codes", "totp"]` | A choice of either code |

Check **`is None`** to detect a satisfied policy. An empty list means the
policy still requires a factor but none is available. Both values are falsy
in Python.

<!-- fmt: off -->

```python title="main.py — password submission"
--8<-- "examples/02_mfa/main.py:password"
```

<!-- fmt: on -->

When another factor is pending, the browser receives a short-lived HTTP-only
cookie named `authentication_token`. It lets the browser resume sign-in for
up to 15 minutes. The account page requires a separate `access_token` cookie.

### Verify the chosen code

Each form submits just the code. The route determines which factor to verify.
Both routes call `validate()` to load the authentication session and check
the current policy. They take Alice's identity ID from that session and check
that their factor is in `pending_factors` before using the code.

#### Authenticator app

`POST /sign-in/totp` checks the code with `totp.verify()`. If it succeeds,
`advance()` records `"totp"` after `"password"`.

<!-- fmt: off -->

```python title="main.py — authenticator code"
--8<-- "examples/02_mfa/main.py:sign-in-totp"
```

<!-- fmt: on -->

#### Backup code

`POST /sign-in/backup-code` calls `backup_codes.verify()` instead. It marks
the code as used in the same transaction as the rest of sign-in. This time
`advance()` records `"backup_codes"` after `"password"`.

<!-- fmt: off -->

```python title="main.py — backup code"
--8<-- "examples/02_mfa/main.py:sign-in-backup-code"
```

<!-- fmt: on -->

Either factor satisfies `AnyOf`. If a code is wrong, Alice can retry the
same form or switch to the other available factor without repeating her password.

### Issue the identity session

Both sign-in paths call the same helper. `complete()` checks that the policy
is satisfied, consumes the authentication session and returns the identity ID
and ordered factor identifiers. The application passes these to `issue()`,
clears the temporary cookie and sets the access cookie.

<!-- fmt: off -->

```python title="main.py — finish sign-in"
--8<-- "examples/02_mfa/main.py:finish"
```

<!-- fmt: on -->

### Handle a change between requests

Suppose Alice submits her password on one device, then generates backup codes
on another. The next choices have changed. Reauth deletes the pending session
and raises `PolicyChangedException`. **Commit that deletion** before asking
Alice to start again. Otherwise the transaction would roll it back.

<!-- fmt: off -->

```python title="database.py — request transaction"
--8<-- "examples/02_mfa/database.py:transaction"
```

```python title="main.py — restart sign-in"
--8<-- "examples/02_mfa/main.py:restart"
```

<!-- fmt: on -->

## What to change for production

Start with the [first guide's production recommendations](first-sign-in.md#what-to-change-for-production).
Adding a second factor introduces a few more decisions.

- **Protect the authenticator secret.** The SQLAlchemy TOTP adapter stores
  the shared secret in plaintext. Encrypt it at rest and keep the encryption
  key separate from the database. Keep provisioning URIs, QR codes and backup
  codes out of logs.
- **Limit code attempts.** A user can retry a code without entering their
  password again. Apply rate limits to both code verification routes and to
  the forms that confirm TOTP setup and generate backup codes.

See the [OWASP MFA cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
for guidance on recovery and changing factors.
