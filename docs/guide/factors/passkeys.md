---
example: "05"
description: Register a passkey and sign in with your device’s screen lock. No password required.
---

# Sign in with passkeys

Alice picks a username for this demo. When she returns, she selects her account in
her browser and unlocks her passkey. She never types a password or an email.

The application owns the username, user handle and passkey labels.
The [WebAuthn factor](../../reference/factors/webauthn.md) verifies the browser's
responses and associates each credential with its owner.

[Try the live example](https://reauth-example-05.fastapicloud.dev/sign-in){ .md-button .md-button--primary }
[View source](https://github.com/frankie567/reauth/tree/main/examples/05_factors_passkeys){ .md-button }

## Run the example

--8<-- "examples/05_factors_passkeys/README.md:run"

## Choose a stable handle

Use a random 16-byte identifier, stored as 32 hexadecimal characters. Give
the authenticator the original bytes. All of Alice's passkeys for this relying
party share that handle, even if her username changes. Set the same identity ID type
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
state record bound to that session. The `challenge()` helper sends the options with
`JSONResponse(options)` and keeps the session and state tokens in separate
short-lived HTTP-only cookies. Cancelling leaves the username available.

The [browser code](https://github.com/frankie567/reauth/blob/main/examples/05_factors_passkeys/static/passkeys.js)
converts the JSON options with `PublicKeyCredential.parseCreationOptionsFromJSON()`,
calls `navigator.credentials.create()` and posts the credential to `/register/finish`.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:finish_registration"
```

<!-- fmt: on -->

Create Alice's account only after Reauth verifies the credential. If someone
claimed the username while Alice was choosing a passkey, remove the new
enrollment and ask her to choose another name. Otherwise, she can sign in.

## Let the browser find the account

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:discover"
```

<!-- fmt: on -->

Omit the identity ID to let the authenticator choose among discoverable
credentials. The browser uses `parseRequestOptionsFromJSON()` and
`navigator.credentials.get()` for this step.

!!! note "Using a hardware security key as a second factor"
    This example requires a [discoverable credential](https://www.w3.org/TR/webauthn-2/#client-side-discoverable-credential)
    (formerly called a **resident key**) so Alice can pick her account without
    typing a username.

    In a classic two-factor sign-in, Alice enters her username and password,
    then touches her hardware security key. The server already knows her account,
    so a **non-discoverable credential** works too. A hardware key can support
    both kinds of credentials.

    To prefer a non-discoverable credential at enrollment, set
    `resident_key="discouraged"`. The authenticator makes the final choice.
    After verifying the password, call
    `await passkeys.start_authentication(session_id=session.token_identifier, identity_id=user.id)`.
    Reauth sends Alice's credential IDs to the browser so the key can find a match.

## Finish sign-in

The browser posts the assertion to `/sign-in/finish`. Reauth checks the
assertion and user handle against the stored credential. Use the enrollment's
owner to complete authentication and issue an identity session.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:finish_sign_in"
```

<!-- fmt: on -->

Return a failure response inside the transaction so a failed verification
still consumes the challenge.

## Manage multiple passkeys

Alice is already signed in when she adds a second passkey. Both `/add/start`
and `/add/finish` use her current identity session. Reauth excludes her existing
credentials and the browser only needs one new cookie for the challenge state.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:add"
```

<!-- fmt: on -->

`CurrentUser` sets `user.session_id` to the validated identity session's public
`token_identifier`. The two session tables can have the same numeric row ID,
so the example uses the random token identifier to bind each challenge to the
session that started it. If Alice signs out and signs back in, she must start
adding the key again.

The application stores a friendly label in an extra column and scopes edits
to Alice's credentials. Before removing a key, check that she has another
way to sign in.

<!-- fmt: off -->

```python title="main.py"
--8<-- "examples/05_factors_passkeys/main.py:remove"
```

<!-- fmt: on -->

The SQLAlchemy adapter protects the enrollment list until commit on PostgreSQL.
This lets the application check the last-key rule and delete in the same
transaction. Removal stops future sign-ins with that credential. It does not
delete a passkey from the user's device.
