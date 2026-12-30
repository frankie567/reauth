# Recover a forgotten password

Alice forgot the password she chose in the [first sign-in flow](../first-sign-in.md).
She can still read email at the address on her account. Send her a single-use link
that lets her choose a new password. Anyone holding that link can use it.

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/04_factors_password) supplies the snippets below. It keeps the original sign-up, password verification and cookie flow.
The [SQLAlchemy password adapter](../../reference/integrations/sqlalchemy/password.md)
already has all the columns needed for recovery on the users table.

[Try the live example](https://reauth-example-04.fastapicloud.dev/sign-up).

## Run the example

--8<-- "examples/04_factors_password/README.md:run"

## Request a link

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/04_factors_password/main.py:forgot"
```

<!-- fmt: on -->

Look up the normalized email and pass the identity ID to
[`forgot_password()`](../../reference/factors/password.md). Reauth replaces any
pending reset and stores an identifier, a verifier and an expiry. Only the
caller receives the complete token. Show the same confirmation when the
address is unknown or the account has no password. In the latter case,
`forgot_password()` raises `NotEnrolledPasswordException`.

Use `request.url_for()` to find the reset form's path and `APP_ORIGIN` to
choose the trusted host. The link carries the token in the query string.
The example disables Uvicorn's access log to keep the token out of it.
If you run a proxy, omit query strings from its logs too.

## Email sending

Reauth generates the reset token. Your application sends the email.
This example uses [Resend](https://resend.com/). To use another provider,
replace `send_email()` and configure its credentials at startup.

Create a [sending key](https://resend.com/api-keys) restricted to a verified
domain and use an address on that domain as `EMAIL_FROM`. Disable link and
open tracking for authentication emails. For a first local test, Resend's
[test sender](https://resend.com/docs/knowledge-base/403-error-resend-dev-domain)
can deliver to your own Resend account address.

<!-- fmt: off -->

```python title="notifications/email.py"
--8<-- "examples/04_factors_password/notifications/email.py:send"
```

<!-- fmt: on -->

FastAPI runs the background task after the function-scoped transaction commits.
A delivery failure leaves the credential to expire. The user can request another
message. The example logs failures without recording the address or message.

## Consume the link and sign out existing sessions

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/04_factors_password/main.py:reset"
```

<!-- fmt: on -->

Opening the link only renders a form with the token in a hidden field.
A mail scanner can open the link without consuming it. The browser posts
the new password and token together. Reauth verifies expiry,
changes the password hash and clears the pending reset. The application revokes
all of Alice's sessions in the same transaction. She signs in again using her
new password. Open the original link again and submit another password. The
server rejects the used token when you submit the form.

!!! tip "Changing a known password"
    When Alice knows her current password, call
    `await password_factor.update_password(user.id, current_password, new_password)`
    from her signed-in account. This verifies the old password and also clears pending resets.
