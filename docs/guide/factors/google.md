# Sign in with Google

Alice wants to use her Google account. The [generic OpenID Connect guide](oidc.md) sets the discovery URL explicitly. Here the Google adapter supplies it and names the factor `google`.

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/07_factors_google) supplies the snippets below.

[Try the live example](https://reauth-example-07.fastapicloud.dev/sign-in).

## Register the application

Create a **Web application** client in [Google Auth Platform](https://developers.google.com/identity/openid-connect/openid-connect). Configure the consent screen and audience. Add your test account if access is restricted. Add each callback under **Authorized redirect URIs**. A JavaScript origin alone does not register a callback.

For local development register `http://localhost:8000/callback`. For FastAPI Cloud register the HTTPS origin followed by `/callback`.

## Run the example

--8<-- "examples/07_factors_google/README.md:run"

## Configure the factor

Use the web client's ID and secret. Google's discovery document is built into the factor. Use a separate database from the generic example so the two apps have independent identities.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/07_factors_google/auth.py:provider"
```

<!-- fmt: on -->

Define the [enrollment](../../reference/integrations/sqlalchemy/oauth2.md) and
[state](../../reference/integrations/sqlalchemy/oauth2_state.md) tables alongside
the session tables. The enrollment links a provider account to a local user.
The state lasts for one authorization attempt.

## Redirect the browser

Request only `openid` for identification. Google returns a code on a top-level GET, so the short-lived state cookie can use `SameSite=Lax`. Reauth sends the PKCE verifier during exchange and checks the ID token against the nonce. The local account uses Google's `sub`, which stays distinct from a changeable email address.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/07_factors_google/main.py:redirect"
```

<!-- fmt: on -->

## Handle the callback

Read `expected_state` from the cookie independently of the returned `state`.
A rejected callback returns a redirect inside the transaction so consumed
state stays consumed. Start a fresh attempt after cancellation.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/07_factors_google/main.py:callback"
```

<!-- fmt: on -->

On the first visit, Reauth returns a provider account. Create a local user
and enroll that account in the same transaction. On subsequent visits, the
provider and account ID resolve the existing enrollment. Never merge accounts
by matching email addresses. If your app also accepts passwords, see how to
[link a provider account](oidc.md#link-a-provider-account) after signing in.

This app discards provider credentials before commit because it only needs
the association. The browser receives a local identity session. Signing out
of this application leaves the Google session alone.

## What to change for production

Keep callback parameters and tokens out of request logs and tracing. Redact
query strings at the proxy and application server. Protect provider credentials
at rest if you need to call APIs later. Clean up expired state records.
