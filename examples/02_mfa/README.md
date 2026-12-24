# Example 02: Multi-factor authentication

<!-- --8<-- [start:run] -->

Python 3.14+, uv, and just are required. Run these commands from `examples/02_mfa/`:

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
export APP_ORIGIN=http://localhost:8000
export COOKIE_SECURE=false
just run
```

1. Open <http://localhost:8000/sign-up> and create a test account.
   The app signs you in automatically and takes you to the account page.
   You'll see `password` as the only verified factor.
2. Confirm your password and choose **Set up TOTP**. Scan the QR code with an
   authenticator app that supports SHA-256. Enter the six-digit code to enable TOTP.
3. Sign out and sign in again. Wait for a new code, enter it and check that
   the account page shows `password → totp`.
4. Enter another fresh code on the account page and choose **Generate backup codes**.
   Save the codes before leaving the page.
5. Sign out and sign in with your password. Choose **Use a backup code** and
   enter one of the saved codes. The page now shows `password → backup_codes`
   and nine codes left. Try the same code on your next sign-in to see it rejected.

Keep `TOKEN_KEY` unchanged between restarts. Running the key generation command
again invalidates existing tokens and backup codes.
`COOKIE_SECURE=false` is only for local HTTP. For HTTPS, leave `COOKIE_SECURE`
unset (defaults to `true`) and set `APP_ORIGIN` to the exact public origin, without
a trailing slash.

<!-- --8<-- [end:run] -->

SQLite stores data in `example.db` by default. Set `DATABASE_URL` to use a
PostgreSQL database instead, including a Neon connection string. PostgreSQL uses
the async Psycopg driver and retains the URL's TLS options.
The example uses Reauth from this checkout and shares the repository's root
`uv.lock` through a uv workspace.

```bash
just lint
just test
```

This teaching application stores TOTP secrets in plaintext. Use a test account
and protect the database. Before deploying, protect TOTP secrets at rest, add
rate limits and plan for account recovery if both the app and backup codes are lost.
