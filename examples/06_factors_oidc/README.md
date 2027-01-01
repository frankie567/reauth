# Example 06: Sign in with OpenID Connect

<!-- --8<-- [start:run] -->

Register `http://localhost:8000/callback` as a redirect URI with your provider.
Use Python 3.14+, uv and just. Run these commands from
`examples/06_factors_oidc/` with your client ID and secret.

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
export APP_ORIGIN=http://localhost:8000
export COOKIE_SECURE=false
export OIDC_DISCOVERY_ENDPOINT=https://accounts.google.com/.well-known/openid-configuration
export OIDC_CLIENT_ID="your-client-id"
export OIDC_CLIENT_SECRET="your-client-secret"
just run
```

Open <http://localhost:8000/sign-in> and choose **Sign in with OpenID Connect**.
Select a test account at your provider. Note the identity ID, sign out and
sign in again with the same provider account. You should see the same ID.

<!-- --8<-- [end:run] -->

<!-- --8<-- [start:conflict] -->

### Try an email conflict

1. Choose a provider account whose email address is new to this app.
   Open <http://localhost:8000/sign-up> and register that address with a
   password you use only for this demo.
2. Choose **Sign in with OpenID Connect** and select that provider account.
   The app tells you the email is already in use.
3. Sign in with the password you just created. Note the identity ID.
4. Choose **Link a provider account** and select the same provider account.
   You should see **OpenID Connect is linked**.
5. Sign out. Choose **Sign in with OpenID Connect** again. Check that you
   get the same identity ID as in step 3.

<!-- --8<-- [end:conflict] -->

## Configuration

The app checks all three `OIDC_*` settings at startup.

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. For HTTPS set `APP_ORIGIN` to the exact public origin without a trailing slash and leave `COOKIE_SECURE` at its secure default.

The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/06_factors_oidc` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
