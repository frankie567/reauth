---
example: "09"
description: Use your Apple Account to sign in to a FastAPI app with Reauth’s Apple adapter.
---

# Sign in with Apple

Alice chooses Sign in with Apple. This example handles two details specific to Apple, a signed client secret and a cross-site form submission.

[Try the live example](https://reauth-example-09.fastapicloud.dev/sign-in){ .md-button .md-button--primary }
[View source](https://github.com/frankie567/reauth/tree/main/examples/09_factors_apple){ .md-button }

## Register the application

Follow [Apple’s web configuration](https://developer.apple.com/help/account/capabilities/configure-sign-in-with-apple-for-the-web/). Associate a Services ID with a primary App ID that has Sign in with Apple enabled. Register your HTTPS domain and full return URL. Create a Sign in with Apple key and keep the downloaded `.p8` file outside the repository. Use a public HTTPS development origin for local testing.

For example, register `https://your-public-host.example/callback` and replace the origin below with that host.

## Run the example

--8<-- "examples/09_factors_apple/README.md:run"

## Configure the factor

Use the Services ID as the web client ID. The adapter signs a short-lived ES256 client secret from the team ID, key ID and private key when exchanging the code. Supply the entire PEM value including newlines as a deployment secret.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/09_factors_apple/auth.py:provider"
```

<!-- fmt: on -->

Define the [enrollment](../../reference/integrations/sqlalchemy/oauth2.md) and
[state](../../reference/integrations/sqlalchemy/oauth2_state.md) tables alongside
the session tables. The enrollment links a provider account to a local user.
The state lasts for one authorization attempt.

## Redirect the browser

When you request the `email` scope, Reauth sets `response_mode=form_post`.
[Apple sends the authorization response](https://developer.apple.com/documentation/signinwithapplerestapi/request-an-authorization-to-the-sign-in-with-apple-server.)
through Alice's browser as a form POST to `/callback`.

!!! note "Why does the state cookie use SameSite=None?"
    The form comes from Apple's site. Browsers withhold [`SameSite=Lax` cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#samesitesamesite-value)
    on cross-site POST requests. Set `SameSite=None` so Alice's browser sends
    the `oauth_state` cookie back to your app.

    Another site could also submit a form to your callback, but it can't read
    the cookie to copy its random value into the form. Reauth [checks that
    the two values match](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.7.1)
    and accepts each `state` only once. The cookie alone can't sign Alice in.

    Only the ten-minute `oauth_state` cookie needs `SameSite=None`. `Secure`
    requires HTTPS and `HttpOnly` keeps the cookie out of JavaScript. The
    identity session cookie stays `SameSite=Lax`.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/09_factors_apple/main.py:redirect"
```

<!-- fmt: on -->

## Handle the callback

Read `expected_state` from the cookie independently of the returned `state`.
Reauth rejects a missing or mismatched cookie before exchanging the code.
A rejected callback returns a redirect inside the transaction so consumed
state stays consumed. Start a fresh attempt after cancellation.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/09_factors_apple/main.py:callback"
```

<!-- fmt: on -->

Apple has no UserInfo endpoint. Reauth identifies Alice by the verified
subject in the ID token, even when she chooses a relay address.

On the first visit, Reauth returns a provider account. Create a local user
and enroll that account in the same transaction. On subsequent visits, the
provider and account ID resolve the existing enrollment. Never merge accounts
by matching email addresses. If your app also accepts passwords, see how to
[link a provider account](oidc.md#link-a-provider-account) after signing in.

Reauth stores the provider tokens on the enrollment. The browser receives
a local identity session. Signing out of this app leaves the Apple session alone.
