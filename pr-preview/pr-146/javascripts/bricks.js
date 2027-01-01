(() => {
  const initial = { top: 'passkey', code: 'bottom' };
  const other = factor => factor === 'passkey' ? 'password' : 'passkey';
  const nextRow = { bottom: 'both', both: 'top', top: 'bottom' };
  const y = { top: 42, both: 82, bottom: 122 };

  function describe({ top, code }) {
    const bottom = other(top);
    const shared = code === 'both';
    const branch = (factor, row) => code === row ? `Sequence(${factor}, totp)` : factor;
    const position = row => [shared ? 130 : code === row ? 150 : 220, y[row]];
    const single = code === 'top' ? bottom : top;
    return {
      positions: {
        [top]: position('top'),
        [bottom]: position('bottom'),
        totp: [shared ? 318 : 290, y[code]],
      },
      python: shared
        ? `policy = Sequence(\n    AnyOf(${top}, ${bottom}),\n    totp,\n)\n`
        : `policy = AnyOf(\n    ${branch(top, 'top')},\n    ${branch(bottom, 'bottom')},\n)\n`,
      caption: shared
        ? 'Start with a passkey or a password. Both paths require a code from an authenticator app (TOTP).'
        : `Sign in with a ${single}, or use a ${other(single)} followed by a code from an authenticator app (TOTP).`,
    };
  }

  function move(state, factor, row) {
    if (factor === 'totp') return { ...state, code: row ?? nextRow[state.code] };
    const top = row ? (row === 'top' ? factor : other(factor)) : other(state.top);
    return { ...state, top };
  }

  function constrain(center, size, limit) {
    return Math.max(size / 2, Math.min(limit - size / 2, center));
  }

  function init() {
    const policy = document.querySelector('.policy');
    if (!policy || policy.dataset.interactive) return;
    policy.dataset.interactive = 'true';
    const board = policy.querySelector('.policy-board');
    const bricks = board.querySelectorAll('[data-factor]');
    const tools = policy.querySelector('.policy-tools');
    const reset = tools.querySelector('button');
    const caption = policy.querySelector('figcaption');
    const code = policy.querySelector('pre code');
    const assignment = document.createTextNode('');
    const split = [...code.childNodes].find(node => node.textContent.includes('\n\n'));
    if (!split) return;
    while (split.nextSibling) split.nextSibling.remove();
    code.append(assignment);

    let state = initial;
    let drag;
    function render(current) {
      const view = describe(current);
      board.toggleAttribute('data-shared', current.code === 'both');
      for (const brick of bricks) {
        const [x, y] = view.positions[brick.dataset.factor];
        brick.style.left = `${100 * x / 440}%`;
        brick.style.top = `${100 * y / 164}%`;
      }
      assignment.data = view.python;
      caption.textContent = view.caption;
      reset.disabled = current.top === initial.top && current.code === initial.code;
    }

    function finish(commit) {
      if (!drag) return;
      const { brick, id, preview } = drag;
      drag = null;
      brick.classList.remove('is-dragging');
      if (brick.hasPointerCapture(id)) brick.releasePointerCapture(id);
      if (commit && preview) state = preview;
      if (preview) render(state);
    }

    for (const brick of bricks) {
      const factor = brick.dataset.factor;
      brick.disabled = false;
      brick.title = factor === 'totp' ? 'Move the code requirement between paths or after both' : 'Swap the passkey and password';
      brick.setAttribute('aria-label', `${brick.textContent}. ${brick.title}`);
      let suppressClick = false;
      brick.addEventListener('click', event => {
        if (drag || (suppressClick && event.detail)) return;
        state = move(state, factor);
        render(state);
      });
      brick.addEventListener('pointerdown', event => {
        if (drag || event.button !== 0 || !event.isPrimary) return;
        suppressClick = false;
        brick.setPointerCapture(event.pointerId);
        drag = { brick, id: event.pointerId, x: event.clientX, y: event.clientY };
      });
      brick.addEventListener('pointermove', event => {
        if (event.pointerId !== drag?.id) return;
        const { clientX: x, clientY: y } = event;
        if (!drag.preview && Math.hypot(x - drag.x, y - drag.y) < 5) return;
        suppressClick = true;
        brick.classList.add('is-dragging');
        const rect = board.getBoundingClientRect();
        const height = (y - rect.top) / rect.height;
        const outside = height < 0 || height > 1 || x < rect.left || x > rect.right;
        const row = factor === 'totp' && Math.abs(height - .5) < .13
          ? 'both' : height < .5 ? 'top' : 'bottom';
        const preview = outside ? state : move(state, factor, row);
        if (preview.top !== drag.preview?.top || preview.code !== drag.preview?.code) {
          drag.preview = preview;
          render(preview);
        }
        brick.style.left = `${constrain(x - rect.left, brick.offsetWidth, rect.width)}px`;
        brick.style.top = `${constrain(y - rect.top, brick.offsetHeight, rect.height)}px`;
      });
      for (const type of ['pointerup', 'pointercancel', 'lostpointercapture']) {
        brick.addEventListener(type, event => {
          if (event.pointerId === drag?.id) finish(type === 'pointerup');
        });
      }
    }
    board.addEventListener('keydown', event => {
      if (event.key === 'Escape') finish(false);
    });
    reset.addEventListener('click', () => {
      finish(false);
      state = initial;
      render(state);
      bricks[0].focus();
    });
    tools.hidden = false;
    render(state);
  }

  if (typeof module !== 'undefined') module.exports = { describe, move, initial };
  if (typeof document === 'undefined') return;
  if (typeof document$ !== 'undefined') document$.subscribe(init);
  else if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
