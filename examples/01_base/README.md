# Example 01: Base sign-in

<!-- --8<-- [start:run] -->

Python 3.14+, uv, and just are required. Run these commands from `examples/01_base/`:

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
export APP_ORIGIN=http://localhost:8000
export COOKIE_SECURE=false
just run
```

Open <http://localhost:8000/sign-up> to create an account, then sign in.
The session expires 12 hours after sign-in, or 30 days if you select **Remember me**.

Keep `TOKEN_KEY` unchanged between restarts. The command above generates a new key;
re-running it invalidates existing tokens. Use a secret manager for deployed keys.
`COOKIE_SECURE=false` is only for local HTTP. For HTTPS, leave `COOKIE_SECURE`
unset (defaults to `true`) and set `APP_ORIGIN` to the exact public origin, without
a trailing slash.

SQLite stores data in `example.db` by default. Set `DATABASE_URL` to use a
PostgreSQL database instead, including a Neon connection string. PostgreSQL uses
the async Psycopg driver and retains the URL's TLS options.
The example uses Reauth from this checkout and shares the repository's root
`uv.lock` through a uv workspace.

```bash
just lint
just test
```

This is a small teaching application. It creates tables at startup instead of
running migrations and does not implement email verification, password recovery, or
rate limiting. Add rate limits before exposing sign-in publicly. Password hashing
is synchronous in this example; account for that cost under concurrent load.

<!-- --8<-- [end:run] -->
