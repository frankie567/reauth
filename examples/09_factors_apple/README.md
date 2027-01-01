# Example 09: Apple

<!-- --8<-- [start:run] -->

Use Python 3.14+, uv and just. The app requires your Services ID, team ID,
key ID and private key at startup. Run these commands from `examples/09_factors_apple/`:

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
export APP_ORIGIN=https://your-public-host.example
export APPLE_CLIENT_ID="your-client-id"
export APPLE_TEAM_ID="your-team-id"
export APPLE_KEY_ID="your-key-id"
export APPLE_PRIVATE_KEY="$(cat /path/to/AuthKey.p8)"
just run
```

Register `https://your-public-host.example/callback` with Apple, replacing the host with your public domain.
Open your public HTTPS origin at `/sign-in`, sign in and note the identity ID.
Sign out and select the same account again. The ID should stay the same.

<!-- --8<-- [end:run] -->

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. For HTTPS set `APP_ORIGIN` to the exact public origin without a trailing slash and leave `COOKIE_SECURE` at its secure default.

The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/09_factors_apple` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
