# Plan your integration

Reauth provides the authentication building blocks. Your application connects them
to its identities, database, and request handling. Before writing code, decide
where each piece belongs.

## Know what your application owns

```mermaid
flowchart TD
    Client["Browser, mobile app, or API client"] --> App["Your application: routes and sign-in flow"]
    App --> Identity["Your identity records and permissions"]
    App --> Reauth["Reauth: factors, sessions, and token verification"]
    Reauth --> Storage["Storage adapters"]
    Storage --> Database["Your database"]
    App --> Delivery["Your email delivery and other services"]
```

| Area               | Reauth provides                                                   | Your application supplies                                       |
| ------------------ | ----------------------------------------------------------------- | --------------------------------------------------------------- |
| Identities         | References to identities by ID                                    | Identity records, registration, and account lifecycle           |
| Factors            | Credential checks and enrollment operations                       | Which methods to offer, enrollment screens, and recovery policy |
| Sign-in flow       | Policy evaluation and authentication sessions that track progress | Sign-in policy, routes, and calls to verify each factor         |
| Signed-in requests | Identity sessions and token validation                            | Token transport, request handling, and permission checks        |
| Storage            | Persistence contracts and SQLAlchemy adapters                     | Database tables, migrations, connections, and transactions      |
| External services  | Email code and OAuth / OpenID Connect building blocks             | Email delivery, provider configuration, and credentials         |

Reauth does not install a ready-made login page or routes. Your application calls
its services from the framework and interface you already use.

## Choose your identities

Decide which existing record represents an identity and which ID Reauth will use
to refer to it. This might be a user, an AI agent, or an organization.

Also decide how identities are created. For example, can anyone register, must
they be invited, or are accounts provisioned by an administrator? If you offer
several sign-in methods, decide how they become linked to the same identity.

**Write down:** the identity model, its ID, and the registration and account-linking
rules.

## Define the sign-in flow

Define which factors your **authentication policy** accepts. A password or
Google login offers a choice. A password followed by an authenticator code
requires both. Decide whether the code is mandatory for everyone or only for
identities enrolled in that factor.

For each method, consider how an identity enrolls and what happens if access is
lost. For example, an authenticator app needs an enrollment flow and a recovery
path, such as backup codes.

Start an authentication session when sign-in begins. Your application verifies
each factor before recording it in the session. Once the policy is satisfied,
complete the authentication session and use the returned identity ID and
verified factor identifiers to issue an identity session.

**Write down:** accepted sign-in paths, enrollment requirements, and recovery paths.

## Connect your storage

Reauth needs to persist enrollments and sessions. Choose the built-in SQLAlchemy
adapters or implement persistence for your storage system.

### SQLAlchemy

Reauth provides SQLAlchemy adapters out of the box in
[`reauth.integrations.sqlalchemy`](../reference/integrations/sqlalchemy/index.md).
They provide persistence implementations and table helpers that you can connect
to your application's schema. Your application owns the tables and migrations.

The SQLAlchemy adapters use an application-owned connection with an active
transaction. Your application decides when to commit or roll back. Plan these
boundaries around the authentication operation, including any required state
changes when authentication fails.

### Other storage systems

For another storage system, implement the persistence methods described in the
[API reference](../reference/index.md). Their **Implementation contract** blocks
specify the guarantees each method needs, including how simultaneous requests
must be handled. These guarantees matter: two requests must not both consume the
same single-use credential.

**Write down:** the storage adapters, required tables and migrations, and where
transactions begin and end.

## Decide how clients stay signed in

Identify your clients: a browser, a mobile app, an API client, or a combination.
Decide how each receives, stores, and sends its session token. Reauth validates
tokens; your application connects that validation to incoming requests.

Choose session lifetimes, whether sessions can be renewed with refresh tokens,
and what signing out revokes. Keep the sign-in-in-progress token separate from
the token that represents a fully authenticated identity.

After validation, your application loads the identity and checks its permissions
before serving a protected resource.

**Write down:** token transport, session duration, renewal behavior, and sign-out
behavior for each client.

## Prepare configuration and services

Identify the secrets and services your chosen flow needs. These may include token
verification keys, OAuth provider credentials, and an email delivery service.
Decide where configuration comes from and how secrets are managed separately from
stored session records.

Plan where authentication errors become responses, where request rate limits are
applied, and how security events reach your logs. Reauth provides a
[logging interface](../reference/logging.md), but your application configures its
output.

**Write down:** required services, secret configuration, and the application layers
responsible for errors, rate limits, and logging.

## Turn the decisions into an implementation plan

Whether you implement the integration yourself or work with an AI agent, keep
these decisions alongside the application code. A short brief is enough:

- **Identity:** model, ID, and registration rules.
- **Authentication:** sign-in policy, enrollment requirements, and recovery paths.
- **Storage:** adapters, tables, and transaction boundaries.
- **Clients:** token transport, session lifetime, renewal, and sign-out.
- **Operations:** secrets, external services, error handling, and logging.

Ask an agent to inspect the application's existing patterns before proposing new
ones. Link it to this Guide and the relevant API contracts, and have it identify
any unresolved decisions before implementing the flow.

Start with one complete path: enroll an identity, sign in, access a protected
resource, and sign out. Include checks that invalid credentials, incomplete
sign-ins, and expired or revoked sessions are rejected.

## Explore the examples

Start with [Build your first sign-in flow](first-sign-in.md) to see how a
FastAPI application connects password sign-in, SQLAlchemy storage, and a session
cookie. Then [add multi-factor authentication](mfa.md) to see how a policy
decides when to ask for a second factor.

Use the [example source](https://github.com/frankie567/reauth/tree/main/examples)
alongside your plan to see where each piece fits in your application.
