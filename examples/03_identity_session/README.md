# Example 03: Refresh an API session

<!-- --8<-- [start:run] -->

With Python 3.14+, uv and just installed, run these commands from `examples/03_identity_session/`.

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
just run
```

Once the server starts, open `http://localhost:8000/docs` for Swagger UI
or `http://localhost:8000/demo` for the interactive client.

<!-- --8<-- [end:run] -->

In Swagger UI, create a test account, sign in and paste the access token into
**Authorize**. Post the refresh token to `/refresh` and authorize again with the replacement.

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/03_identity_session` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
