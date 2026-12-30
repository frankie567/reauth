# Example 03: Refresh an API session

<!-- --8<-- [start:run] -->

Python 3.14+, uv, and just are required. Run these commands from `examples/03_identity_session/`:

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
just run
```

Open [Swagger UI](http://localhost:8000/docs) or the [interactive client](http://localhost:8000/demo).
Create a test account, sign in, and use the access token with **Authorize**.
Post the refresh token to `/refresh` and authorize again with the replacement.

<!-- --8<-- [end:run] -->

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/03_identity_session` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
