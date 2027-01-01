<h1><a href="https://frankie567.github.io/reauth/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/frankie567/reauth/main/brand/readme-header-dark.svg">
    <img src="https://raw.githubusercontent.com/frankie567/reauth/main/brand/readme-header.svg" alt="Reauth — Composable authentication for Python." width="1280">
  </picture>
</a></h1>

Add passkeys to your existing sign-in page or build the whole flow with Reauth. Keep your user model, database, and framework.

For example, let users sign in with a passkey or with a password followed by a code from their authenticator app.

```python
from reauth.authentication_session import AnyOf, Sequence

policy = AnyOf(
    passkey,
    Sequence(password, totp),
)
```

`AnyOf` accepts either path. `Sequence` requires both steps in order. Here, `passkey`, `password`, and `totp` are factors you’ve already configured.

Pass this policy to your [authentication session service](https://frankie567.github.io/reauth/reference/authentication_session/#reauth.authentication_session.AuthenticationSessionService). Your app verifies each factor and Reauth tracks which steps are still required across requests.

<p align="center">
  <strong><a href="https://frankie567.github.io/reauth/">Documentation</a></strong> ·
  <strong><a href="https://frankie567.github.io/reauth/guide/">Guide</a></strong> ·
  <strong><a href="https://github.com/frankie567/reauth">Source code</a></strong>
</p>

<p align="center">
  <a href="https://github.com/frankie567/reauth/actions"><img src="https://github.com/frankie567/reauth/workflows/Build/badge.svg" alt="build"></a>
  <a href="https://codecov.io/gh/frankie567/reauth"><img src="https://codecov.io/gh/frankie567/reauth/branch/master/graph/badge.svg" alt="codecov"></a>
  <a href="https://badge.fury.io/py/reauth"><img src="https://badge.fury.io/py/reauth.svg" alt="PyPI version"></a>
  <a href="https://www.bestpractices.dev/projects/14975"><img src="https://www.bestpractices.dev/projects/14975/baseline" alt="OpenSSF Baseline"></a>
</p>

> [!WARNING]
> Reauth is in early development. Expect breaking API changes.

## Vision

<!-- --8<-- [start:vision] -->

I want Reauth to be the first library you reach for when you need authentication in Python, **even if all you need is one piece**.

Say you want to add passkeys to an app you’ve spent years building. You should get to keep your user model, your sessions and the sign-in page you’ve tweaked a hundred times.

### Why I’m building another authentication library

I’m [François Voron](https://github.com/frankie567), a Python developer and open-source maintainer. Over the years, I’ve built two projects that gave me very different answers to the same question.

**How much of your authentication stack should you have to build yourself?**

With [FastAPI Users](https://github.com/fastapi-users/fastapi-users), I built a library that gives you ready-made routes for registration, sign-in and password recovery inside your FastAPI app.

With [Fief](https://github.com/fief-dev/fief), I went a step further and built a separate service that handles the whole sign-in experience for you.

I came away from both convinced that **you should own your authentication stack**. Decisions like who can sign up or how someone recovers a lost account go right to the heart of your product.

Here’s where I kept getting stuck with FastAPI Users. What happens after a user enters the right password? One app sets a session cookie. Another returns a token. A third asks for a second factor before it can do either.

Shipping a sign-in route meant picking a flow for you. And for every app that needed something a little different, I’d find myself adding yet another hook or override.

Meanwhile, perfectly reusable Python code was buried inside FastAPI routes and dependencies. I wanted to be able to take that logic out and use it anywhere.

### What belongs in Reauth?

- **Independent components.** Each piece should work on its own. If you come back for MFA a year after adding passkeys, you should find an API you already know.
- **Safe defaults.** Reauth should follow the standards and RFCs, taking the safest approach wherever they leave room for interpretation. I build on established libraries, especially when it comes to cryptography.
- **Optional integrations.** Our SQLAlchemy adapters save you the work of writing queries while letting you keep your own tables and migrations. We may add adapters for other popular ORMs and web frameworks over time.

I have no plans to ship ready-made routes, a login UI, a standalone server or a hosted service.

### What about all that glue code?

You’ll write more of it. I’m happy to make that trade-off, especially now that AI coding agents can do much of the work.

I’d gladly ask an agent to add a “Sign in with a passkey” button to my app and connect it to my routes. Making sure the challenge belongs to this sign-in attempt and can only be used once? **That’s the kind of detail I want Reauth to get right for everyone.**

### Where I want to take Reauth

#### First, stabilize what’s here

I want to see where people get stuck, fill gaps in the API and sweat the small stuff, right down to the name of a method or an argument. Good documentation and runnable examples should make it easy for you and your coding agent to get started.

What would give me the confidence to call it **1.0**? Widespread use and a few major projects or companies happy to recommend Reauth.

#### Next, OAuth and OpenID Connect servers

Today you can use Reauth to let people sign in with Google. I want to make it just as easy to put a “Sign in with *your app*” button on someone else’s site.

You’d write the endpoints for your OAuth authorization server or OpenID Connect provider. Reauth would handle the protocol details.

I’m particularly interested in letting agents connect to your app through the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/specification/latest/basic/authorization). That includes support for Client ID Metadata Documents (CIMD) and Dynamic Client Registration (DCR).

#### Later, optional user management

If you’re starting from scratch, you might welcome some help with registration or email verification. I’d like to offer those pieces, too. Teams and organizations could follow, and I’m open to exploring roles and permissions someday.

<!-- --8<-- [end:vision] -->

## Development

### Setup environment

We use [uv](https://docs.astral.sh/uv/) to manage the development environment and production build, and [just](https://github.com/casey/just) to manage command shortcuts. Ensure they are installed on your system.

Run `just install` to install the development dependencies and pre-commit hooks.

### Run unit tests

You can run all the tests with:

```bash
just test
```

By default, tests run against an in-memory SQLite database. To run tests against other DBMS, PostgreSQL and MySQL, you'll need a Docker installation. Then, run the tests with:

```bash
just test-db
```

### Format the code

Execute the following command to apply linting and check typing:

```bash
just lint
```

### Publishing a release

1. Commit the release entries under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).
   From a clean release branch with Git signing configured, run `just version patch`,
   `just version minor`, or `just version major`. The recipe updates the version,
   changelog, and lockfile and creates a signed commit.
2. Preview the release body with `just release-notes <version>`, then push the branch
   and merge the release PR into `main`.
3. With the GitHub CLI authenticated, run `just release <PR number>`. This signs and
   pushes a tag for the exact commit that landed, even if `main` has advanced.
   After the checks pass, CI publishes to PyPI and then publishes the GitHub release.

The PyPI Trusted Publisher must match `build.yml` and the GitHub `release` environment.

## Serve the documentation

The documentation and landing page use [Zensical](https://zensical.org/).
Start the local preview with:

```bash
just docs-serve
```

Open http://localhost:8000. The preview reloads when documentation changes.
Edit pages in `docs/` and configure the site in `zensical.toml`.

Build the static site into `site/` with:

```bash
just docs-build
```

## License

This project is licensed under the terms of the MIT license.
