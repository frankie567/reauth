# Example 10: TOTP

<!-- --8<-- [start:run] -->

Python 3.14+, uv, and just are required. Run these commands from `examples/10_factors_totp/`:

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
export APP_ORIGIN=http://localhost:8000
export COOKIE_SECURE=false
just run
```

Create a test account at <http://localhost:8000/sign-up>. Confirm your password,
scan the QR code with an app supporting SHA-256, six digits and a 30-second
period, then enter its first code. Sign out and sign back in with a new code.
Confirm the password and wait for the next code to remove the authenticator from your account.

<!-- --8<-- [end:run] -->

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. Use `COOKIE_SECURE=false` only for local HTTP. For HTTPS set `APP_ORIGIN` to the exact public origin without a trailing slash and leave `COOKIE_SECURE` at its secure default.

The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/10_factors_totp` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
