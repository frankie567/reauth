# Sign in with GitHub

Alice wants to sign in with GitHub without granting repository access. This example uses a GitHub OAuth App. Reauth exchanges the authorization code and looks up the authenticated GitHub user.

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/08_factors_github) supplies the snippets below.

## Register the application

Register an [OAuth App](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) in GitHub developer settings. Set the homepage to your application origin and the authorization callback URL to the address below. Use separate registrations for local and deployed callbacks.

For local development register `http://localhost:8000/callback`. For FastAPI Cloud register the HTTPS origin followed by `/callback`.

## Run the example

--8<-- "examples/08_factors_github/README.md:run"

## Configure the factor

The GitHub factor knows the authorization, token and profile endpoints. GitHub OAuth does not return an OpenID Connect ID token. The factor calls the authenticated user endpoint and uses its numeric ID as the account ID, so a change of login does not create another identity.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/08_factors_github/auth.py:provider"
```

<!-- fmt: on -->

Define the [enrollment](../../reference/integrations/sqlalchemy/oauth2.md) and
[state](../../reference/integrations/sqlalchemy/oauth2_state.md) tables alongside
the session tables. The enrollment links a provider account to a local user.
The state lasts for one authorization attempt.

## Redirect the browser

Use S256 PKCE. The saved state cookie binds the callback to the browser that started sign-in. No repository or private email scopes are needed. To fetch a primary email separately, request `user:email` and use the factor's `get_email()` while the provider token is available. Keep the GitHub ID as the account key.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/08_factors_github/main.py:redirect"
```

<!-- fmt: on -->

## Handle the callback

Read `expected_state` from the cookie independently of the returned `state`.
A rejected callback returns a redirect inside the transaction so consumed
state stays consumed. Start a fresh attempt after cancellation.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/08_factors_github/main.py:callback"
```

<!-- fmt: on -->

On the first visit, Reauth returns a provider account. Create a local user
and enroll that account in the same transaction. On subsequent visits, the
provider and account ID resolve the existing enrollment. Never merge accounts
by matching email addresses. If your app also accepts passwords, see how to
[link a provider account](oidc.md#link-a-provider-account) after signing in.

This app discards provider credentials before commit because it only needs
the association. The browser receives a local identity session. Signing out
of this application leaves the GitHub session alone.

## What to change for production

Keep callback parameters and tokens out of request logs and tracing. Redact
query strings at the proxy and application server. Protect provider credentials
at rest if you need to call APIs later. Clean up expired state records.
