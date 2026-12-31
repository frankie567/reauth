# Sign in with OpenID Connect

Alice chooses **Sign in with OpenID Connect**. She signs in at her provider,
which redirects her back to your app with an authorization code. How does
your app know who just signed in?

Reauth exchanges the code for tokens and validates the ID token. Your app
creates a local account for Alice on her first visit. When she returns,
Reauth recognizes her by the subject (`sub`) the provider assigned to her.
In both cases, your app opens a local session.

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/06_factors_oidc) supplies the snippets below.

## Register the application

Register a confidential web client with an OpenID Connect (OIDC) provider
that supports discovery, S256 PKCE and a client secret. For new accounts
this example also requires a verified email address. On FastAPI Cloud,
register your app's public HTTPS origin followed by `/callback`.

Copy the client ID, client secret and the URL of the provider's discovery
document. The example uses [Google](https://developers.google.com/identity/openid-connect/openid-connect).
To use another provider, replace the three `OIDC_*` settings below.

## Run the example

--8<-- "examples/06_factors_oidc/README.md:run"

## Configure the OIDC factor

Add two tables alongside your users and sessions. The
[state table](../../reference/integrations/sqlalchemy/oauth2_state.md) holds
one authorization attempt. The [enrollment table](../../reference/integrations/sqlalchemy/oauth2.md)
stores the provider tokens and records which local user owns each provider account.

Pass the same database connection to `SQLAlchemyOIDCFactor` and
the state service. Reauth reads the provider's endpoints, issuer and signing
key location from the discovery document. We'll add a session check to the
state service when we [link an account](#link-a-provider-account).

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/06_factors_oidc/auth.py:provider"
```

<!-- fmt: on -->

Reauth looks up enrollments by the factor's `identifier` (here, `"oidc_client"`)
and the subject from the ID token. Keep the identifier stable for each issuer.
If you switch issuers, choose a new identifier because two issuers can assign
the same subject to different people.

## Start sign-in

Call `provider.start()` with the redirect URI you registered. Request `openid`
to sign in and `email` because this app needs an address to create a user.
Reauth stores the nonce and PKCE verifier for the callback.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/06_factors_oidc/main.py:redirect"
```

<!-- fmt: on -->

Redirect Alice to the returned URL and save the state token in an HTTP-only
cookie. When she returns, the cookie tells your app which sign-in attempt
this browser started.

## Handle the callback

Pass the provider's `code` and `state` to `provider.callback()`. Read
`expected_state` independently from the cookie. Reauth checks the state,
exchanges the code and validates the ID token.

For a sign-in attempt, there are two possible results.

- **New provider account.** Reauth returns an `oauth_account`. Call
  `provider.get_email(oauth_account)` and check that the address is verified.
  If it's available, create a local user and call
  `provider.enroll(user_id, oauth_account)` in the same transaction.
- **Returning user.** Reauth returns an `enrollment`. Its `identity_id`
  already identifies Alice's local account.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/06_factors_oidc/main.py:callback"
```

<!-- fmt: on -->

If the callback fails, return a response inside the transaction so any state
Reauth consumed stays consumed. Alice can start a fresh sign-in attempt.

!!! warning "A verified email can still belong to another account"
    Providers can [reassign email addresses](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability).
    If the app signed Alice in by email alone, the next person to receive
    her address could gain access to her account.

Both registration paths normalize the email and try to insert a user.
The unique constraint on `users.email` handles competing requests. If the
address is taken, `create_user()` returns `None` and the app asks Alice to
use her original sign-in method. It creates neither a link nor a session.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/06_factors_oidc/main.py:create-user"
```

<!-- fmt: on -->

## Open a local session

Include the OIDC factor in your authentication policy. The example uses
`AnyOf` so either OIDC or a password can satisfy the policy. For an OIDC-only
app, inject `provider: Provider` and pass `policy=provider` to
`SQLAlchemyAuthenticationSessionService`.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/06_factors_oidc/auth.py:policy"
```

<!-- fmt: on -->

Pass `enrollment.identity_id` and the provider to `finish_sign_in()`.
It advances the authentication session with the verified factor, completes
it and issues an identity session for Alice.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/06_factors_oidc/main.py:session"
```

<!-- fmt: on -->

## Link a provider account

What if Alice already uses a [password](../first-sign-in.md) with the same
email address? She signs in with her password and chooses **Link a provider
account**. The app takes her identity ID from the current session and sends
her to the provider to choose an account.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/06_factors_oidc/main.py:link"
```

<!-- fmt: on -->

This time, `redirect_to_provider()` passes `identity_id=user.id` to
`provider.start()`. It requests only `openid` and asks the provider to show
an account picker. The user's session identifier travels in the server-side
state so the callback can check that Alice is still signed in.

The state cookie ties the callback to Alice's browser. She could still sign
out and sign back in while the provider page is open. Reauth can create the
enrollment before `provider.callback()` returns, so check the original session
in `consume()`, before Reauth exchanges the code.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/06_factors_oidc/auth.py:link-state"
```

<!-- fmt: on -->

If Alice signed out or changed sessions, the link fails. Reauth also rejects
an account already linked to someone else. On success, Alice keeps her
current session and can use either method next time.

--8<-- "examples/06_factors_oidc/README.md:conflict"
