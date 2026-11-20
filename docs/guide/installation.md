---
hide:
    - navigation
---

# Installation

Reauth is an authentication toolkit for Python 3.14 and later.

Add Reauth to your project with [uv](https://docs.astral.sh/uv/) or pip:

=== "uv"

    ```bash
    uv add reauth
    ```

=== "pip"

    ```bash
    pip install reauth
    ```

For passkeys and security keys, install the `webauthn` extra with `uv add 'reauth[webauthn]'`.
Add the `sqlalchemy` extra as well to use the built-in credential and ceremony-state adapters.

Next, [build your first sign-in flow](first-sign-in.md) with FastAPI and SQLAlchemy.

!!! warning "Expect API changes"

    Reauth is an early-stage project. Pin your dependency version and review changes
    before upgrading.
