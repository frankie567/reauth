# Example 11: Email OTP

<!-- --8<-- [start:run] -->

Python 3.14+, uv, and just are required. Run these commands from `examples/11_factors_email_otp/`:

```bash
just install
export TOKEN_KEY="$(uv run python -c 'import secrets; print(secrets.token_hex(32))')"
export APP_ORIGIN=http://localhost:8000
export COOKIE_SECURE=false
export RESEND_API_KEY="your-sending-key"
export EMAIL_FROM="Reauth <no-reply@your-verified-domain.com>"
just run
```

Open <http://localhost:8000/sign-in> and request a code at an address you control.
Enter the six letters or digits in the same browser within ten minutes.
Sign out and request a new code to sign in again. Configure a verified Resend sender
with tracking disabled.

<!-- --8<-- [end:run] -->

Keep `TOKEN_KEY` stable between restarts. Store deployed secrets outside the repository. For HTTPS set `APP_ORIGIN` to the exact public origin without a trailing slash and leave `COOKIE_SECURE` at its secure default.

The app creates its tables at startup in SQLite (`example.db`). For FastAPI Cloud, configure a dedicated PostgreSQL database through `DATABASE_URL` and set the application directory to `examples/11_factors_email_otp` in the repository. The example uses Reauth from the uv workspace.

```bash
just lint
just test
```
