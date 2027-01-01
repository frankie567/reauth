---
title: Composable authentication for Python
description: Add passkeys to your existing sign-in page or build the whole flow with Reauth. Keep your user model, database, and framework.
hide:
    - navigation
    - toc
---

<div class="landing" id="__skip" tabindex="-1">
<section class="landing-hero" aria-labelledby="hero-title">
<div class="hero-copy">
<h1 id="hero-title">Composable <br>authentication <br>for <span>Python.</span></h1>
<p class="hero-description">Add passkeys to your existing sign-in page or build the whole flow with Reauth. Keep your user model, database, and framework.</p>
</div>
<figure class="policy" aria-labelledby="policy-title">
<div class="art-heading"><strong id="policy-title">Sign-in policy</strong><span>Python</span></div>

```python
from reauth.authentication_session import AnyOf, Sequence

policy = AnyOf(
    passkey,
    Sequence(password, totp),
)
```

<div class="policy-paths">
<div class="policy-board" role="group" aria-label="Sign-in paths">
<svg viewBox="0 0 440 164" aria-hidden="true">
<g fill="none" stroke="currentColor" stroke-width="2">
<path d="M246 82H411" class="common-path"/>
<path class="branches" d="M22 82H46Q58 82 58 70V54Q58 42 70 42H370Q382 42 382 54V70Q382 82 394 82H411M46 82Q58 82 58 94V110Q58 122 70 122H370Q382 122 382 110V94Q382 82 394 82"/>
</g>
<circle cx="22" cy="82" r="6" fill="currentColor"/>
<circle cx="412" cy="82" r="14" fill="var(--md-default-fg-color)"/>
<path d="M405 82l5 5 9-10" fill="none" stroke="var(--md-default-bg-color)" stroke-width="2.5"/>
</svg>
<button type="button" class="factor" data-factor="passkey" disabled>Passkey</button>
<button type="button" class="factor" data-factor="password" disabled>Password</button>
<button type="button" class="factor" data-factor="totp" disabled>TOTP</button>
</div>
<div class="policy-tools" hidden><span>Drag or tap a brick to change the policy</span><button type="button" disabled>Reset</button></div>
</div>
<figcaption aria-live="polite" aria-atomic="true">Sign in with a passkey, or use a password followed by a code from an authenticator app (TOTP).</figcaption>
</figure>
<div class="hero-controls">
<div class="hero-actions">
<a class="md-button md-button--primary" href="guide/">Start building <span aria-hidden="true">→</span></a>
<a class="md-button" href="https://github.com/frankie567/reauth">Explore the code</a>
</div>
<button class="install-command" type="button" data-clipboard-text="uv add reauth" aria-label="Copy install command" title="Copy install command"><span aria-hidden="true">$</span> <code>uv add reauth</code><svg class="install-copy-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/></svg></button>
</div>
</section>
<section class="landing-features" aria-labelledby="features-title">
<h2 id="features-title">Use only what you need</h2>
<div class="integration-steps">
<section><h3>Add a sign-in method</h3><p>Offer <a href="guide/factors/passkeys/">passkeys</a> alongside passwords or social login. Reauth verifies the browser’s response and makes sure each challenge can only be used once.</p></section>
<section><h3>Decide when to require MFA</h3><p>Ask for a second factor after a password, or accept a passkey on its own. An <a href="reference/authentication_session/#reauth.authentication_session.AuthenticationSessionService">authentication session</a> tracks progress across requests.</p></section>
<section><h3>Manage signed-in sessions</h3><p>Keep your existing sessions or use Reauth’s <a href="reference/identity_session/">identity sessions</a> to issue, refresh, and revoke tokens. You decide how long users stay signed in.</p></section>
</div>
</section>
<section class="landing-closing"><div><h2>Own your authentication stack</h2><p>You write the routes and design the UI. Use the <a href="reference/integrations/sqlalchemy/">SQLAlchemy adapters</a> with your tables or write an adapter for your database.</p><p>Reauth is in early development. Expect breaking API changes. <a href="vision/">Read the vision</a>.</p></div><a class="md-button" href="guide/plan-your-integration/">Plan your integration <span aria-hidden="true">→</span></a></section>
</div>
