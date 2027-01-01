---
example: "03"
description: Rotate access and refresh tokens, then reuse an old token to see the session revoked.
---

# Refresh an API session

Alice signs in to a command-line client on Monday. When she runs another
command on Tuesday, her five-minute access token has expired. How can the
client keep working without storing her password?

Give it **two tokens**. The client sends the **access token** with API
requests. It keeps the **refresh token** to get a new pair when the access
token expires. Alice can keep doing this for seven days from her first sign-in.

The standalone FastAPI example
shows how to implement this with an [identity session](../reference/identity_session.md).

## Try it here

Choose **Sign in**, then **GET /me**. Choose **Refresh** and call **GET /me** again.
You should see the same identity. Now try **Reuse old token**. The client
automatically calls **GET /me** again with the newest access token. Both
requests return **401** because reuse revokes every token from that sign-in.

<iframe id="session-demo" src="https://reauth-example-03.fastapicloud.dev/demo" title="Try API token rotation with a disposable account" loading="lazy" style="display:block;border:0;width:100%"></iframe>
<script>
  const demo = document.getElementById("session-demo")
  window.addEventListener("message", event => {
    if (event.source !== demo.contentWindow || event.origin !== new URL(demo.src).origin) return
    const height = event.data?.demoHeight
    if (Number.isInteger(height) && height > 0) demo.height = height
  })
</script>

The client creates a disposable account and keeps the tokens in memory.
Choose **Sign out** to revoke them before closing the page.

[Open interactive client](https://reauth-example-03.fastapicloud.dev/demo){ .md-button .md-button--primary }
[Swagger UI](https://reauth-example-03.fastapicloud.dev/docs){ .md-button }
[View source](https://github.com/frankie567/reauth/tree/main/examples/03_identity_session){ .md-button }

## Run locally

--8<-- "examples/03_identity_session/README.md:run"

## Follow along with curl

The commands below use the hosted API. Run them in the same terminal.
If you started the server locally, set `api=http://localhost:8000` instead.

```bash
api=https://reauth-example-03.fastapicloud.dev
```

### Create a test account

Choose a unique address at `example.com` and a throwaway password. Save the
JSON in a variable so you can send the same details when you sign in.

```bash
credentials='{
  "email": "alice-42@example.com",
  "password": "only-for-this-demo"
}'

curl "$api/sign-up" --json "$credentials"
```

The API returns the registered address. If you see **Email already registered**,
change `alice-42` and run the block again.

### Sign in

```bash
curl "$api/sign-in" --json "$credentials"
```

The [first sign-in flow](first-sign-in.md) used a cookie. Here the API returns
JSON with two tokens and the time when the access token expires. Keep this
response handy for the next two requests.

```json
{
  "access_token": "access_…",
  "refresh_token": "refresh_…",
  "expires_at": 1800000000
}
```

Give each token its own prefix and set the two lifetimes independently.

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

Replace `YOUR_ACCESS_TOKEN` with the full `access_token` value from sign-in.
Keep the word `Bearer` and the space after it.

```bash
curl "$api/me" --header "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

You should see your account ID and `"factors": ["password"]`. In Swagger UI,
paste only the token into **Authorize**. FastAPI's `HTTPBearer` extracts the
credential. Reauth verifies it and checks expiry.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/03_identity_session/main.py:me"
```

<!-- fmt: on -->

### Refresh the session

Use the `refresh_token` from sign-in in the JSON body. You can try this
immediately or wait five minutes for the access token to expire.

```bash
curl "$api/refresh" --json '{"refresh_token": "YOUR_REFRESH_TOKEN"}'
```

The response contains a **new pair**. Repeat the request to `/me` with the
old access token to see **401 Unauthorized**. Then use the new access token.
You should see the same account ID as before.

Each refresh preserves the original seven-day deadline. If Alice refreshes
two minutes before that deadline, her new access token lasts only two minutes.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/03_identity_session/main.py:refresh"
```

<!-- fmt: on -->

!!! warning "What if someone reuses a refresh token?"
    Repeat the refresh request with the **original** refresh token. Reauth
    revokes the whole session family, including the newest pair. Both the
    refresh request and the next call to `/me` return **401 Unauthorized**.

    Reauth marks the family revoked before raising `ReusedRefreshTokenException`.
    Returning a response lets the function-scoped transaction commit that change.
    Raising an HTTP exception here would roll it back.

### Sign out

Use the latest access token. If you tried reusing a refresh token, sign in
again first and use the access token from that response.

```bash
curl --include --request POST "$api/sign-out" \
  --header "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

A successful sign-out returns **204 No Content**. Neither token can be used again.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/03_identity_session/main.py:revoke"
```

<!-- fmt: on -->
