# Sign in with OpenID Connect

Alice chooses **Sign in with OpenID Connect**. An identity provider verifies her and sends a short-lived authorization code back to the application. The server exchanges that code for tokens, verifies the ID token and opens a local session.

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/06_factors_oidc) supplies the snippets below.

## Register the application

Register a confidential web client with an OpenID provider that supports authorization code flow, S256 PKCE and a client secret. For the Google configuration below, [create a web client](https://developers.google.com/identity/openid-connect/openid-connect) and register the exact redirect URI. Use the discovery document from the provider's documentation.

For local development register `http://localhost:8000/callback`. For FastAPI Cloud register the HTTPS origin followed by `/callback`.

## Run the example

--8<-- "examples/06_factors_oidc/README.md:run"

## Configure the factor

The discovery document supplies the authorization endpoint, token endpoint, issuer and signing key location. The application uses the configured discovery URL as the provider identifier. Keep it stable and under server control. A subject identifier is meaningful only within its issuer.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/06_factors_oidc/auth.py:provider"
```

<!-- fmt: on -->

Define the [enrollment](../../reference/integrations/sqlalchemy/oauth2.md) and
[state](../../reference/integrations/sqlalchemy/oauth2_state.md) tables alongside
the session tables. The enrollment links a provider account to a local user.
The state lasts for one authorization attempt.

## Redirect the browser

Request the `openid` scope. The state cookie binds the return trip to this browser. The nonce binds the ID token to this attempt. With S256 PKCE, the browser carries a challenge while the server keeps the verifier for the code exchange.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/06_factors_oidc/main.py:redirect"
```

<!-- fmt: on -->

## Handle the callback

Read `expected_state` from the cookie independently of the returned `state`.
A rejected callback returns a redirect inside the transaction so consumed
state stays consumed. Start a fresh attempt after cancellation.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/06_factors_oidc/main.py:callback"
```

<!-- fmt: on -->

On the first visit, Reauth returns a provider account. Create a local user
and enroll that account in the same transaction. On subsequent visits, the
provider and account ID resolve the existing enrollment. Never merge accounts
by matching email addresses.

This app discards provider credentials before commit because it only needs
the association. The browser receives a local identity session. Signing out
of this application leaves the OpenID Connect session alone.

## What to change for production

Keep callback parameters and tokens out of request logs and tracing. Redact
query strings at the proxy and application server. Protect provider credentials
at rest if you need to call APIs later. Clean up expired state records.
