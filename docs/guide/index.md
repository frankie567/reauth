# Core concepts

An authentication system answers two questions: **Who is signing in?** and
**How do we know it is them?** Reauth gives your application building blocks to
answer those questions and remember the result across requests.

## Identity: who is signing in?

An **identity** is an entity your application recognizes and authenticates. It can
be a user, an AI agent, an organization, or anything that makes sense in your
application's context.

For example, Alice's user account is an identity. Her email address, password, and Google account are
ways to identify or authenticate her; they are not separate users.

Your application owns its identity records. Reauth refers to them by ID, so you
can use your existing identity model without replacing it.

## Factor: how do they prove it?

A **factor** is a way to authenticate an identity: a password, a code from an
authenticator app, an email code, or a login through a provider such as Google.

An **enrollment** connects an identity to a factor and holds what that factor
needs to check future sign-ins. One identity can have several enrollments, so
Alice can use different ways to sign in to the same account.

```mermaid
flowchart TD
    Identity["Alice's identity"] --> Password["Password enrollment"]
    Identity --> Authenticator["Authenticator app enrollment"]
    Identity --> Google["Google account enrollment"]
```

An **authentication policy** defines which factors your application accepts,
which it requires together, and in what order. For example, Alice might be able
to sign in with Google or with a password followed by a code from her
authenticator app.

The password and code provide two different kinds of proof. This is
multi-factor authentication (MFA). Simply offering several sign-in methods
does not make a sign-in MFA.

## Authentication session: signing in

An **authentication session** is a short-lived record of a sign-in in progress.
It can begin before the identity is known. It records which factors the
application has verified, in order, and which factors the policy allows next.

In Alice's case, a successful Google sign-in satisfies the policy. If she
chooses her password, the session records that the application verified it.
**The authenticator code is still pending.** Alice can enter it on the next
screen without repeating her password.

```mermaid
flowchart LR
    Start["Start authentication session"] --> Google["Verify Google sign-in"]
    Start --> Password["Verify password"]
    Password --> Code["Verify authenticator code"]
    Code --> Complete["Complete authentication session"]
    Google --> Complete
    Complete --> App["Application issues identity session"]
```

Your application verifies each factor before recording it in the session.
Once the identity is known and the policy is satisfied, your application can
complete the session. Reauth removes it and returns the identity ID and the
factor identifiers in verification order.

## Identity session: staying signed in

An **identity session** records the authenticated identity and the factors
verified during sign-in.
It lets Alice continue using the application without repeating the sign-in flow
on every request.

The client receives a **token**: a secret credential it presents on later requests.
Reauth validates that token against the stored session so the application can
recognize the signed-in identity. Sessions expire and can be revoked, for example
when Alice signs out. Optional refresh tokens allow a session to be renewed.

```mermaid
sequenceDiagram
    participant Client as Alice's browser
    participant App as Application
    participant Reauth
    Client->>App: Request with session token
    App->>Reauth: Validate identity session
    Reauth-->>App: Authenticated identity
    App-->>Client: Response allowed for that identity
```

An identity session establishes **who** is making a request. Your application
still decides **what they may do**, such as whether Alice may edit a document.
That separate decision is called authorization.

## Token hashing: checking a secret without storing it

Both kinds of session use tokens. Anyone holding a valid token can present it,
so the complete token must remain secret.

Reauth's built-in token system splits a token into a public **identifier** and a
random **secret**. The identifier finds the stored record. Instead of storing the
secret itself, the application stores a **verifier**: a value used to check whether
a supplied secret matches.

The built-in verifier uses **keyed hashing (HMAC)**: it combines the secret with a
server-held key to produce that verification value. This is a one-way operation,
not encryption that can be undone to recover the token.

```mermaid
flowchart TD
    Token["Token presented by client"] --> Identifier["Public identifier"]
    Token --> Secret["Secret"]
    Identifier --> Record["Find stored session and verifier"]
    Secret --> Hash["Keyed hash"]
    Key["Server-held key"] --> Hash
    Hash --> Compare["Compare with stored verifier"]
    Record --> Compare
    Compare --> Checks["Check session validity and expiry"]
```

This means a read-only leak of session records does not directly reveal usable
tokens. The server key must be kept separate from those records, and client tokens
still need protection. Hashing does not protect a token stolen from a browser.

Keeping the identifier separate also makes it easier to change the server's secret
key or hashing method. The identifier still finds the same session, while its
verifier can be updated the next time the token is used. The client keeps the same
token.

The built-in tokens also contain a checksum to reject malformed tokens early.
The checksum is not proof of authenticity; secret verification provides that proof.

With these concepts in place, [plan your integration](plan-your-integration.md).
