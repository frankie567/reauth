---
example: "11"
description: Use a one-time code from your inbox to create an account or sign in without a password.
---

# Sign in with an email code

Alice enters her email address and receives a short code. The same form
works for new and returning users. She can close the page before verification
without creating an account.

The application treats control of the mailbox as its single sign-in
factor. Use the [MFA guide](../mfa.md) to require a second factor.

[Try the live example](https://reauth-example-11.fastapicloud.dev/sign-in){ .md-button .md-button--primary }
[View source](https://github.com/frankie567/reauth/tree/main/examples/11_factors_email_otp){ .md-button }

## Run the example

--8<-- "examples/11_factors_email_otp/README.md:run"

## Use the address as the enrollment

Every user in this example has a verified address. Implement `get_enrollment()`
on the [SQLAlchemy adapter](../../reference/integrations/sqlalchemy/email_otp.md)
by reading that user. The separate `email_otps` table holds temporary codes.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/11_factors_email_otp/auth.py:factor"
```

<!-- fmt: on -->

## Bind a code to one sign-in

Start an authentication session with the email factor as the policy. Supply
the existing identity ID when known. For sign-up, leave it unset. In both
cases, [`create()`](../../reference/factors/email_otp.md) stores a verifier
and gives the application the raw code once.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/11_factors_email_otp/main.py:send"
```

<!-- fmt: on -->

Only the browser that started this request has the authentication cookie.
Alice can read the email on her phone and enter the code back on her laptop.
A fresh request starts a new session and replaces the browser's cookie.

## Email sending

Reauth generates the one-time code. Your application sends the email.
This example uses [Resend](https://resend.com/). To use another provider,
replace `send_email()` and configure its credentials at startup.

Create a [sending key](https://resend.com/api-keys) restricted to a verified
domain and use an address on that domain as `EMAIL_FROM`. Disable link and
open tracking for authentication emails. For a first local test, Resend's
[test sender](https://resend.com/docs/knowledge-base/403-error-resend-dev-domain)
can deliver to your own Resend account address.

<!-- fmt: off -->

```python title="notifications/email.py"
--8<-- "examples/11_factors_email_otp/notifications/email.py:send"
```

<!-- fmt: on -->

FastAPI runs the background task after the function-scoped transaction commits.
A delivery failure leaves the credential to expire. The user can request another
message. The example logs failures without recording the address or message.

## Verify the code before creating the account

Validate the cookie first. Pass the server-side session ID to `consume()`.
The verified email comes from its return value. The form only supplies a code.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/11_factors_email_otp/main.py:verify"
```

<!-- fmt: on -->

A valid code is consumed once. If there is no associated identity yet, insert
one with the verified address. Record that factor and complete authentication
before replacing the temporary cookie with an identity session.

If another browser created the account first, the savepoint rolls back
only the failed insert. The code stays consumed and Alice must request
a fresh code for the existing account.

## What to change for production

**Rate-limit both endpoints before deploying to production.**

- **`POST /sign-in`** — Limit code requests per email address to prevent
  inbox flooding and per client to protect your sending quota across addresses.
- **`POST /verify`** — A code expires after ten minutes, which still leaves
  time for repeated guesses. Limit failed attempts per email address across
  sign-in sessions so requesting a new code doesn't reset the limit.
