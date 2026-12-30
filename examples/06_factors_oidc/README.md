# Example 06: OpenID Connect

<!-- --8<-- [start:run] -->

Python 3.14+, uv, and just are required. Run these commands from `examples/06_factors_oidc/`:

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

Register `http://localhost:8000/callback` with OpenID Connect.
Open <http://localhost:8000/sign-in>, sign in and note the identity ID.
Sign out and select the same account again. The ID should stay the same.

<!-- --8<-- [end:run] -->

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. For HTTPS set `APP_ORIGIN` to the exact public origin without a trailing slash and leave `COOKIE_SECURE` at its secure default.

The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/06_factors_oidc` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
