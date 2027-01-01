# Example 05: Passkeys

<!-- --8<-- [start:run] -->

Python 3.14+, uv, and just are required. Run these commands from `examples/05_factors_passkeys/`:

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
export APP_ORIGIN=http://localhost:8000
export COOKIE_SECURE=false
just run
```

Open <http://localhost:8000/sign-in> in a recent browser with passkey support.
Choose a username, create a passkey, then select **Sign in with a passkey**.
Rename your key and add another using a different authenticator. Sign out,
sign in with the second key and remove the first. Keep at least one key.
Localhost and the deployed hostname have separate credentials.

<!-- --8<-- [end:run] -->

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. For HTTPS set `APP_ORIGIN` to the exact public origin without a trailing slash and leave `COOKIE_SECURE` at its secure default.

The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/05_factors_passkeys` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
