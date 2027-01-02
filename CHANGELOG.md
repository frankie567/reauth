# Changelog

Add curated entries under `Unreleased`, using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
categories. From a clean checkout, run `just version patch` (or `minor`, `major`,
or an explicit version) to update the package version and changelog, open the
commit editor, and create a signed commit. After the release PR merges into `main`,
run `just release <PR number>` to sign and push the release tag.
Use `just release-notes <version>` to preview the GitHub release body.
Public security details must follow coordinated disclosure.
Earlier release notes are in [GitHub Releases](https://github.com/frankie567/reauth/releases).

## [Unreleased]

## [0.9.1] - 2027-01-02

### Changed

- Shared links to the docs and all 11 live examples now include page-specific previews. Example 03 opens the interactive client by default, with Swagger UI still at `/docs`.

### Security

- The `webauthn` extra now requires `cbor2>=6.3.0` to prevent a crash when processing malformed CBOR ([GHSA-ffh5-vwcq-7ccw](https://github.com/agronholm/cbor2/security/advisories/GHSA-ffh5-vwcq-7ccw)).

## [0.9.0] - 2027-01-01

### Added

- Sign up and sign in with email codes in a new guide and FastAPI example.
- Learn to enroll, verify and remove TOTP in a dedicated guide and FastAPI app.
- Implement Sign in with Apple with a new guide and FastAPI example.
- Sign in with GitHub using the new guide and FastAPI example.
- Sign in with Google using the new guide and FastAPI example.
- Show how to sign in with OpenID Connect, handle email conflicts and link a provider to a password account.
- Register and manage discoverable passkeys in a new passwordless FastAPI example and guide.
- Add password recovery with Resend in a new guide and FastAPI example.
- Refresh and revoke bearer tokens in a new FastAPI guide with a live API client.
- Learn how to combine a password, TOTP and backup codes with the policy API in the new MFA guide and runnable FastAPI example.

### Changed

- **Breaking change** — WebAuthn no longer re-exports dependency enums or option structures. Use strings such as `resident_key="required"` and `attestation_roots={"packed": [pem]}`. Both start methods return `(state_token, options)` with a JSON-ready dictionary. Replace attribute access with keys such as `options["allowCredentials"]` and pass `options` directly to your JSON response without `options_to_json()`.
- **Breaking change** — Import the frozen `VerifiedRegistration` for `accept_attestation()` from `reauth.factors.webauthn`. Compare `fmt`, `credential_type` and `credential_device_type` directly with strings.
- Explore sign-in policies by moving factors in the landing page diagram. The README shows the same starting policy.
- The new [Vision](https://frankie567.github.io/reauth/vision/) page replaces the Roadmap and explains Reauth’s design choices and priorities.

## [0.8.0] - 2026-12-21

### Added

- Define authentication policies with `Sequence`, `AnyOf`, `IfEnrolled`, `Skip`, factors and async policy resolvers in `reauth.authentication_session`.
- Use `evaluate_policy()` to check whether a session satisfies a policy, needs another factor or cannot continue.

### Changed

- Pass `policy=` instead of `factors=` to authentication session services. `complete()` now returns the identity ID and ordered factor identifiers. Catch `PolicyChangedException` inside the transaction and commit the session deletion before restarting sign-in.
- Expire in-progress authentication sessions before migrating storage. Rename `used_factors` to `verified_factors`, drop `step` and `amr`, add nullable JSON `pending_factors`, and make `context` non-null with `{}` for empty context.
- Pass ordered factor identifiers as `verified_factors=` to `IdentitySessionService.issue()`. Replace the identity session `amr` column with non-null JSON `verified_factors`. Map existing values to configured identifiers where unambiguous or expire those sessions.

### Removed

- Remove `reauth.amr`, `FactorBase.AMR`, `step` and `advance_by`. Use factor identifiers for verification history and policies for ordering and alternatives.
- Replace `AuthenticationSessionService.get_available_factors()` with `session.pending_factors` for eligible factor identifiers. Use `evaluate_policy()` if you need factor instances.

## [0.7.0] - 2026-12-18

### Added

- OAuth2 factors now expose `get_email()` to retrieve an account's email and verification status from OpenID Connect providers, Google, Apple, and GitHub.

## [0.6.1] - 2026-12-15

### Fixed

- SQLAlchemy adapters now read columns whose database names differ from their SQLAlchemy keys.

## [0.6.0] - 2026-12-15

### Added

- WebAuthn factor with multiple credentials per identity, attestation policy, single-use ceremony state, and SQLAlchemy storage.
- Password factor with enrollment, verification, password changes, and single-use reset tokens. The `password` extra provides Argon2 hashing through pwdlib.
- SQLAlchemy adapters and table factories for authentication and identity sessions, backup codes, email OTP, HOTP, TOTP, and OAuth2 enrollments and state. `SQLAlchemyPasswordFactor` stores password state in the application's identity table.

### Changed

- `FactorBase` now uses `get_enrollments()` to support multiple enrollments per identity. Custom factors with a singular `get_enrollment()` can inherit from `SingleEnrollmentFactorBase`.
- Replace `reauth.crypto` with injectable token providers and verifiers in `reauth.tokens`, including checksummed tokens and an HMAC verifier with key rotation. Update custom persistence to store token identifiers and verifiers for sessions and OAuth2 state, and code verifiers for email OTP and backup codes.
- `AuthenticationSessionService.advance()` and `complete()` now take the session token and validate it before changing the session.
- `OAuth2Factor.callback()` now requires `expected_state`. Save the state returned by `start()` in the initiating browser's flow and pass the saved value to the callback.
- Callers own transaction commits and rollbacks for identity session storage. Commit any session-family revocation triggered by `ReusedRefreshTokenException` before handling the failure outside the transaction.
- `IdentitySessionService.validate()` now reads a snapshot and locks only for verifier upgrades, reusing the verification result when possible. Use a fresh snapshot to observe committed revocations. Custom adapters must rename both locking lookups to `get_by_token_identifier_for_update()` and `get_by_refresh_token_identifier_for_update()` and implement a non-locking `get_by_token_identifier()`.
- Set custom access and refresh token lifetimes when issuing an identity session, or a custom access token lifetime when refreshing it. Refresh preserves the family's original deadline. Rename the service constructor options and attributes to `default_lifetime` and `default_refresh_token_lifetime`.

### Fixed

- Preserve the stored OAuth2 refresh token and its expiry when a later login omits the refresh token.
- OpenID Connect factors refresh cached signing keys when an ID token has an unknown `kid`, allowing logins to continue after key rotation.
- OpenID Connect token exchanges now return `expires_at=None` when the provider omits `expires_in`.
- Validate that OAuth2 callback state belongs to the configured provider.
- Raise `InvalidIDTokenException` for malformed OpenID Connect ID tokens.
- Raise `IdentityMismatchException` when a factor is completed for a different identity than the one attached to the authentication session.
- GitHub OAuth2 accepts omitted expiry fields and raises an OAuth2 exception for non-integer expiry values or token errors, even on HTTP 200. Callers using `TokenResponse.expires_at` directly must handle `None`.

## [0.5.0] - 2026-10-27

### Changed

- GitHub OAuth2's `get_primary_email()` now returns the primary email address and its verification status as a tuple.

### Fixed

- Keep TOTP verification within the configured clock drift window.

Source: [v0.5.0 release notes](https://github.com/frankie567/reauth/releases/tag/v0.5.0).

## [0.4.2] - 2026-09-26

### Fixed

- Handle non-ASCII inputs in TOTP and HOTP gracefully.

Source: [v0.4.2 release notes](https://github.com/frankie567/reauth/releases/tag/v0.4.2).

[Unreleased]: https://github.com/frankie567/reauth/compare/v0.9.1...HEAD
[0.9.1]: https://github.com/frankie567/reauth/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/frankie567/reauth/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/frankie567/reauth/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/frankie567/reauth/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/frankie567/reauth/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/frankie567/reauth/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/frankie567/reauth/releases/tag/v0.5.0
[0.4.2]: https://github.com/frankie567/reauth/releases/tag/v0.4.2
