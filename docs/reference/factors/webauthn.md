# WebAuthn

Install `reauth[webauthn]` and subclass `WebAuthnFactor` to supply storage and
a stable, opaque user handle through `get_user_handle()`.

| Setting | Accepted values | Default |
| --- | --- | --- |
| `resident_key` | `"required"`, `"preferred"`, `"discouraged"` | `"preferred"` |
| `user_verification` | `"required"`, `"preferred"`, `"discouraged"` | `"required"` |
| `authenticator_attachment` | `"platform"`, `"cross-platform"`, `None` | `None` |
| `attestation` | `"none"`, `"indirect"`, `"direct"`, `"enterprise"` | `"none"` |

## Browser options

Both start methods return a state token and a JSON-compatible dictionary.
Keep the token with the initiating session or in a separate HTTP-only cookie.
Send the dictionary directly as the JSON response body.

```python
state_token, options = await passkeys.start_authentication(session_id=session.id)
response = JSONResponse(options)
```

Challenges, user handles and credential IDs are already base64url-encoded.
Enrollment lists existing credentials in `options["excludeCredentials"]`.
Pass `identity_id` to `start_authentication()` to restrict sign-in to the
account's `allowCredentials`. Omit it for discoverable sign-in, which leaves
that key out. Pass the browser's JSON response and the saved state token to
the matching finish method.

## Attestation policies

Use format names for trust anchors, for example
`attestation_roots={"packed": [root_pem_bytes]}`. To decide which verified
registrations to accept, override `accept_attestation()`. The hook receives
a frozen `VerifiedRegistration` from `reauth.factors.webauthn`.

Compare `registration.fmt`, `registration.credential_type` and
`registration.credential_device_type` with strings such as `"packed"`,
`"public-key"` and `"multi_device"`. The raw `attestation_object` is available
as bytes. A format check alone cannot distinguish packed self-attestation
from manufacturer attestation.

::: reauth.factors.webauthn
    options:
        show_attribute_values: false

::: reauth.factors.webauthn.state
