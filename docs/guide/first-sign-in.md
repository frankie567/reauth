---
example: "01"
description: Create an account with an email and password, stay signed in with a cookie, then sign out.
---

# Build your first sign-in flow

This example connects FastAPI, SQLAlchemy, and Reauth into a small application:

- A sign-up form creates a user with an email address and a password.
- Submitting the sign-in form starts an authentication session.
- After sign-in, the browser receives an identity session token in an HTTP-only cookie.
- The account page validates that session and greets the user.
- **Remember me** sets the session lifetime to 30 days.
- Signing out revokes the session and clears the cookie.

The Python snippets below come directly from the runnable example in `examples/01_base/`.

[Try the live example](https://reauth-example-01.fastapicloud.dev){ .md-button .md-button--primary }
[View source](https://github.com/frankie567/reauth/tree/main/examples/01_base){ .md-button }

The authentication policy requires only a password, so the application can
start and complete the **authentication session** in one request. The
**identity session** keeps the user signed in across subsequent requests.

## Installation

Use Python 3.14 or later. Install Reauth with the `password` extra for password
hashing and the `sqlalchemy` extra for the storage adapters. The example uses
FastAPI with its standard dependencies and the async SQLite driver.

=== "uv"

    ```bash
    uv add 'reauth[password,sqlalchemy]' 'fastapi[standard]>=0.121.0' aiosqlite
    ```

=== "pip"

    ```bash
    pip install 'reauth[password,sqlalchemy]' 'fastapi[standard]>=0.121.0' aiosqlite
    ```

For PostgreSQL, also install `psycopg[binary]`.

## Define the user and database lifecycle

The application owns its `users` table. Alongside the email, it includes the
password and reset fields expected by the SQLAlchemy password adapter. The `User`
dataclass contains only the identity fields needed by the page; password hashes
are never passed to the template. Reauth's table helpers define separate tables
for authentication sessions and identity sessions.

The lifespan context opens the database for setup and keeps the **engine** alive
until shutdown. Each request gets its own connection and transaction from that
engine, rather than sharing one connection across concurrent requests.

<!-- fmt: off -->

```python title="database.py"
--8<-- "examples/01_base/database.py"
```

<!-- fmt: on -->

`engine.begin()` commits when the operation succeeds and rolls back on an
unexpected exception. `SignInRequired` is handled specially: any pending session
revocation is committed before the exception reaches the redirect handler. FastAPI's
[`scope="function"`](https://fastapi.tiangolo.com/tutorial/dependencies/dependencies-with-yield/#early-exit-and-scope)
closes this dependency **before sending the response**. This ensures session writes
are committed before the browser receives the session cookie.

The SQLite connection uses `autocommit=False` so reads and writes participate in
the transaction. Creating tables at startup keeps this example easy to run; use
your application's migration system for a deployed schema.

## Connect factors, sessions, and the session cookie

The password factor and both session services share the same request-scoped
connection. Passing `policy=password_factor` to the authentication session
service makes that factor the only requirement for sign-in.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/01_base/auth.py:services"
```

<!-- fmt: on -->

The cookie is HTTP-only, uses `SameSite=Lax`, and is secure by default. Its
maximum age matches the time remaining on the server-side session.

The exact-origin check protects the POST forms against cross-origin submissions,
including login CSRF. Requests with a missing or different `Origin` are rejected;
`APP_ORIGIN` must match the origin the browser visits.

## Define the forms

Both forms use [Pydantic form models](https://fastapi.tiangolo.com/tutorial/request-form-models/).
The credentials model validates email addresses and password length, and normalizes
emails to lowercase. The sign-in model adds the optional **Remember me** checkbox.

<!-- fmt: off -->

```python title="forms.py"
--8<-- "examples/01_base/forms.py"
```

<!-- fmt: on -->

## Sign up

Registration is an application concern. The sign-up route creates the identity
and enrolls its password in the same transaction, then redirects to sign-in.
The unique email constraint prevents duplicate accounts, including simultaneous
sign-ups. A savepoint lets the route render a duplicate-email error without
leaving the transaction unusable.

<!-- fmt: off -->

```python title="main.py — sign up"
--8<-- "examples/01_base/main.py:sign-up"
```

<!-- fmt: on -->

The password factor hashes the password before storing it. The form never fills
in the password again after an error.

## Sign in

`GET /sign-in` renders the form. `POST /sign-in` starts an authentication
session, looks up the user by email, and verifies the password. An unknown email
or a wrong password produces the same error. The route rolls back the transaction
so the failed attempt leaves no session behind.

After verification, `advance()` records the password factor and attaches the
user's ID to the session. `complete()` checks that the policy is satisfied,
removes the authentication session, and returns the identity ID and verified
factor identifiers. The route passes both to `issue()` to create the identity
session. Only the identity session token goes to the browser.

<!-- fmt: off -->

```python title="main.py — sign in"
--8<-- "examples/01_base/main.py:sign-in"
```

<!-- fmt: on -->

The default identity session lifetime is 12 hours. Checking **Remember me** sets it to 30
days for this sign-in. Both deadlines are measured from sign-in. The redirect
uses status 303 so the browser follows it with a GET request.

## Render the authenticated page

```mermaid
sequenceDiagram
    participant Browser
    participant App as FastAPI application
    participant Reauth
    Browser->>App: GET / with session cookie
    App->>Reauth: Validate session token
    alt Session is valid
        Reauth-->>App: Identity session
        App->>App: Load user
        App-->>Browser: Account page
    else Token is missing, invalid, or expired
        Reauth-->>App: Authentication error
        App-->>Browser: Redirect to sign-in
    end
```

The `get_current_user` dependency validates the token and looks up the user by
the identity ID stored in the session.

<!-- fmt: off -->

```python title="auth.py — current user"
--8<-- "examples/01_base/auth.py:current-user"
```

<!-- fmt: on -->

The dependency returns a `User` or raises `SignInRequired`. Its exception handler
clears the cookie and redirects to sign-in. Form validation errors render the
form again with a message, without including submitted credentials in the response.

<!-- fmt: off -->

```python title="main.py — exception handlers"
--8<-- "examples/01_base/main.py:handlers"
```

<!-- fmt: on -->

The `account` route uses the user returned by the dependency to render the template.

<!-- fmt: off -->

```python title="main.py — authenticated page"
--8<-- "examples/01_base/main.py:account"
```

<!-- fmt: on -->

## Sign out

Signing out is a same-origin POST. It revokes the session on the server and
clears the cookie in the browser.

<!-- fmt: off -->

```python title="main.py — sign out"
--8<-- "examples/01_base/main.py:sign-out"
```

<!-- fmt: on -->

## What to change for production

The example covers sign-up, sign-in and sign-out. When you adapt it to your
application, pay particular attention to these areas.

- **Protect the session cookie.** Serve the application over HTTPS, keep
  `COOKIE_SECURE` at its default of `true` and set `APP_ORIGIN` to the exact
  public origin, such as `https://app.example.com`.
- **Keep the token key stable.** Store `TOKEN_KEY` in a secret manager and
  share it across application instances. Generating a new key at each startup
  would sign everyone out.
- **Limit repeated attempts.** Add rate limits to sign-up and sign-in. See
  [OWASP's guidance on login throttling](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#login-throttling).

Next, [add multi-factor authentication](mfa.md) with an authenticator app and
single-use backup codes.
