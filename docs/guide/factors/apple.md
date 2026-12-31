# Sign in with Apple

Alice chooses Sign in with Apple. This example handles two details specific to Apple, a signed client secret and a cross-site form submission.

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/09_factors_apple) supplies the snippets below.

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

[Apple returns a cross-site POST](https://developer.apple.com/documentation/signinwithapplerestapi/request-an-authorization-to-the-sign-in-with-apple-server.)
when requesting email. A browser normally withholds a `SameSite=Lax` cookie
on that request. Render a small confirmation form with the returned fields.
When Alice chooses **Continue to Reauth**, her browser posts from the app's own
origin and includes the original state cookie. Only this second route exchanges
the code. Apple has no UserInfo endpoint. Identify Alice by the verified subject
even when she chooses a relay address.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/09_factors_apple/main.py:redirect"
```

<!-- fmt: on -->

## Handle the callback

Read `expected_state` from the cookie independently of the returned `state`.
A rejected callback returns a redirect inside the transaction so consumed
state stays consumed. Start a fresh attempt after cancellation.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/09_factors_apple/main.py:callback"
```

<!-- fmt: on -->

On the first visit, Reauth returns a provider account. Create a local user
and enroll that account in the same transaction. On subsequent visits, the
provider and account ID resolve the existing enrollment. Never merge accounts
by matching email addresses. If your app also accepts passwords, see how to
[link a provider account](oidc.md#link-a-provider-account) after signing in.

This app discards provider credentials before commit because it only needs
the association. The browser receives a local identity session. Signing out
of this application leaves the Apple session alone.

## What to change for production

Keep callback parameters and tokens out of request logs and tracing. Redact
form bodies at the proxy and application server. Protect provider credentials
at rest if you need to call APIs later. Clean up expired state records.
