# Refresh an API session

Alice signs in to a command-line client. Five minutes later her access token expires.
Can the client keep working without storing her password?

Give it **two tokens**. The client presents the access token to the API and saves
the refresh token for the moment it needs a new pair. Both belong to the same
[identity session](../reference/identity_session.md).

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/03_identity_session) supplies the snippets below.
Open [Swagger UI](https://reauth-example-03.fastapicloud.dev/docs) or use the client below.

## Try it here

Choose **Sign in**, then **GET /me**. Choose **Refresh** and call **GET /me** again.
You should see the same identity. Now try **Reuse old token**. The API rejects
the request and revokes the whole session family. Sign in again to start over.

<iframe src="https://reauth-example-03.fastapicloud.dev/demo" title="Try API token rotation with a disposable account" loading="lazy" style="border:0;width:100%;height:21rem"></iframe>

The client generates disposable credentials and holds tokens only in memory.
Reloading the page forgets them. Use **Sign out** to revoke them on the server.

## Run the example

--8<-- "examples/03_identity_session/README.md:run"

## Follow along with curl

Run the blocks in order in the same shell with `curl`, `jq` and `openssl`.
For a local server, change `api` to `http://localhost:8000`.

### Create an account and sign in

```bash
api=https://reauth-example-03.fastapicloud.dev
credentials=$(jq -n --arg email "$(openssl rand -hex 12)@example.com" \
  --arg password "$(openssl rand -hex 24)" '{email: $email, password: $password}')
curl -fsS "$api/sign-up" --json "$credentials"
pair=$(curl -fsS "$api/sign-in" --json "$credentials")
unset credentials
```

The [first sign-in flow](first-sign-in.md) used a cookie. Here the API returns
JSON. Give each token its own prefix and set the two lifetimes independently.

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/03_identity_session/auth.py:lifetime"
```

<!-- fmt: on -->

Complete the authentication session before issuing the pair. The identity ID
and verified factors come from the completed sign-in.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/03_identity_session/main.py:issue"
```

<!-- fmt: on -->

### Call a protected endpoint

```bash
access=$(jq -r .access_token <<< "$pair")
curl -fsS "$api/me" -H "Authorization: Bearer $access"
```

In Swagger UI, paste just the access token into **Authorize**. FastAPI's
`HTTPBearer` extracts the credential. Reauth verifies it and checks expiry.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/03_identity_session/main.py:me"
```

<!-- fmt: on -->

### Rotate the pair

```bash
previous=$(jq -c '{refresh_token}' <<< "$pair")
pair=$(curl -fsS "$api/refresh" --json "$previous")
curl -i "$api/me" -H "Authorization: Bearer $access"
access=$(jq -r .access_token <<< "$pair")
curl -fsS "$api/me" -H "Authorization: Bearer $access"
```

Expect a **401** for the old access token, then the original identity.
Refresh works even after access expires. Each rotation preserves the original
one-hour deadline. Refreshing after 58 minutes buys at most two more minutes.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/03_identity_session/main.py:refresh"
```

<!-- fmt: on -->

!!! warning "Commit even when reuse fails"
    Reauth marks the family revoked before raising `ReusedRefreshTokenException`.
    Returning a response lets the function-scoped transaction commit that change.
    Raising an HTTP exception here would roll it back.

Try replaying the previous refresh token. Both requests should now return **401**.

```bash
curl -i "$api/refresh" --json "$previous"
curl -i "$api/me" -H "Authorization: Bearer $access"
```

### Sign out

For a normal sign-out, skip the replay step or sign in again first.
Revocation also accepts a replaced or expired token from the family.

```bash
access=$(jq -r .access_token <<< "$pair")
curl -i -X POST "$api/sign-out" -H "Authorization: Bearer $access"
unset access pair previous
```

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/03_identity_session/main.py:revoke"
```

<!-- fmt: on -->

## What to change for production

Use TLS and a platform credential store. Serialize refresh requests so two
workers cannot accidentally replay a token. Replace both credentials together
and require a fresh sign-in if renewal fails. Keep replaced rows until the
family deadline so Reauth can detect reuse. Plan cleanup of expired accounts
and sessions, and limit sign-in attempts.
