# Sign in with passkeys

Alice picks a username once. When she returns, she selects her account in
her browser and unlocks her passkey. She never types a password or an email.

The [standalone FastAPI example](https://github.com/frankie567/reauth/tree/main/examples/05_factors_passkeys) supplies the snippets below. The application owns the username, user handle and passkey labels.
The [WebAuthn factor](../../reference/factors/webauthn.md) verifies the browser's
responses and associates each credential with its owner.

[Try the live example](https://reauth-example-05.fastapicloud.dev/sign-in).

## Run the example

--8<-- "examples/05_factors_passkeys/README.md:run"

## Choose a stable handle

Use a random 16-byte identifier, stored as 32 hexadecimal characters. Give
the authenticator the original bytes. All of Alice's passkeys for this relying
party share that handle, even if her username changes. Set the same ID type
on both session tables and the [WebAuthn tables](../../reference/integrations/sqlalchemy/webauthn.md).

<!-- fmt: off -->

```python title="auth.py"
--8<-- "examples/05_factors_passkeys/auth.py:factor"
```

<!-- fmt: on -->

The relying party ID is the hostname. The allowed origin includes the scheme
and any non-default port. Decide on a stable HTTPS hostname before enrolling
real credentials.

## Register the first passkey

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:register"
```

<!-- fmt: on -->

The server remembers the requested username in an authentication session.
Reauth stores the random identity ID and challenge in a separate, single-use
state record bound to that session. Both start methods return a state token
and a dictionary. The `challenge()` helper sends the dictionary directly with
`JSONResponse(options)` and keeps the session and state tokens in separate
short-lived HTTP-only cookies. Cancelling leaves the username available.

The [browser code](https://github.com/frankie567/reauth/blob/main/examples/05_factors_passkeys/static/passkeys.js)
converts the JSON options with `PublicKeyCredential.parseCreationOptionsFromJSON()`,
calls `navigator.credentials.create()` and posts the credential to `/finish`.
Only a verified registration creates the account. Alice then signs in.

## Let the browser find the account

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:discover"
```

<!-- fmt: on -->

Omit the identity ID to let the authenticator choose among discoverable
credentials. The browser uses `parseRequestOptionsFromJSON()` and
`navigator.credentials.get()` for this step.

!!! note "Discoverable and non-discoverable credentials"
    A [discoverable credential](https://www.w3.org/TR/webauthn-2/#client-side-discoverable-credential)
    was formerly called a **resident key**. This example requires one.
    For a username-first flow, set `resident_key="discouraged"`
    during enrollment. This expresses a preference, not a guarantee. Look up the
    username before sign-in and call
    `await passkeys.start_authentication(session_id=session.id, identity_id=user.id)`.
    Reauth supplies that user's credential IDs so a non-discoverable key can respond.

## Finish the challenge

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:finish"
```

<!-- fmt: on -->

The server reads the ceremony from its own session. For sign-in, Reauth
checks the assertion and user handle against the stored credential. Advance
with the enrollment's owner. Return a failure response inside the transaction
so a failed verification still consumes the challenge.

## Manage multiple passkeys

When Alice adds a second key, start enrollment with her signed-in ID and
username. Reauth excludes her existing credential IDs. Check the signed-in
owner again on completion. The application stores a friendly label in an
extra column and scopes edits to Alice's credentials.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:remove"
```

<!-- fmt: on -->

The SQLAlchemy adapter protects the enrollment list until commit on PostgreSQL.
This lets the application check the last-key rule and delete in the same
transaction. Removal stops future sign-ins with that credential. It does not
delete a passkey from the user's device.

## What to change for production

Require recent authentication for key changes. Plan recovery if all devices
are lost. Clean up expired challenges and incomplete sessions. Use a database
with row locking for concurrent key management.
