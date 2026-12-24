const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function playground() {
  const brick = factor => Object.assign(new EventTarget(), {
    dataset: { factor }, offsetWidth: 54, offsetHeight: 20, style: {}, classList: { add() {}, remove() {} },
    setAttribute() {}, focus() { this.focused = true; },
    setPointerCapture(id) { this.capture = id; },
    hasPointerCapture(id) { return this.capture === id; },
    releasePointerCapture() { this.capture = null; },
  });
  const passkey = brick('passkey');
  const password = brick('password');
  const totp = brick('totp');
  const reset = new EventTarget();
  const caption = {};
  const code = { childNodes: [{ textContent: '\n\n' }], append(node) { this.assignment = node; } };
  const board = Object.assign(new EventTarget(), {
    querySelectorAll: () => [passkey, password, totp],
    getBoundingClientRect: () => ({ top: 50, left: 100, right: 320, height: 82, width: 220 }),
    toggleAttribute(name, value) { this.shared = value; },
  });
  const elements = {
    '.policy-tools': { querySelector: () => reset },
    '.policy-board': board,
    'pre code': code,
    figcaption: caption,
  };
  const policy = { dataset: {}, querySelector: selector => elements[selector] };
  vm.runInNewContext(fs.readFileSync(require.resolve('../../docs/javascripts/bricks.js'), 'utf8'), {
    document: { readyState: 'complete', querySelector: () => policy, createTextNode: () => ({}) },
  });
  function emit(target, type, values = {}) {
    target.dispatchEvent(Object.assign(new Event(type), {
      pointerId: 1, isPrimary: true, button: 0, clientX: 245, clientY: 111, ...values,
    }));
  }
  return { emit, board, passkey, password, totp, caption, reset, code: code.assignment };
}

test('drag previews the new policy and the following click does not advance it again', () => {
  const { emit, totp, board, code } = playground();
  const sharedPolicy = 'policy = Sequence(\n    AnyOf(passkey, password),\n    totp,\n)\n';
  emit(totp, 'pointerdown');
  emit(totp, 'pointermove', { clientY: 91 });
  assert.equal(board.shared, true);
  assert.equal(code.data, sharedPolicy);
  emit(totp, 'pointerup', { clientY: 91 });
  emit(totp, 'click', { detail: 1 });
  assert.equal(totp.capture, null);
  assert.equal(board.shared, true);
  assert.equal(code.data, sharedPolicy);
});

test('dragging shared TOTP onto the passkey path and resetting restores the original policy', () => {
  const { emit, board, passkey, password, totp, code, caption, reset } = playground();
  const originalCaption = caption.textContent;
  emit(totp, 'click', { detail: 1 });
  assert.equal(board.shared, true);
  const gap = parseFloat(password.style.top) - parseFloat(passkey.style.top);
  assert.ok(gap * board.getBoundingClientRect().height / 100 > passkey.offsetHeight);

  emit(totp, 'pointerdown', { clientX: 259, clientY: 91 });
  emit(totp, 'pointermove', { clientY: 71 });
  emit(totp, 'pointerup', { clientY: 71 });
  emit(totp, 'click', { detail: 1 });
  assert.equal(board.shared, false);
  assert.equal(totp.style.top, passkey.style.top);
  assert.equal(code.data, 'policy = AnyOf(\n    Sequence(passkey, totp),\n    password,\n)\n');
  assert.equal(reset.disabled, false);

  emit(reset, 'click');
  assert.equal(code.data, 'policy = AnyOf(\n    passkey,\n    Sequence(password, totp),\n)\n');
  assert.equal(totp.style.top, password.style.top);
  assert.equal(caption.textContent, originalCaption);
  assert.equal(reset.disabled, true);
});

test('click, keyboard activation and reset update the policy and focus', () => {
  const { emit, passkey, password, code, caption, reset } = playground();
  const original = code.data;
  emit(passkey, 'click', { detail: 1 });
  assert.match(code.data, /Sequence\(passkey, totp\)/);
  assert.match(caption.textContent, /password, or use a passkey/);
  emit(password, 'click', { detail: 0 });
  assert.equal(code.data, original);
  emit(password, 'click');
  assert.equal(reset.disabled, false);
  emit(reset, 'click');
  assert.equal(reset.disabled, true);
  assert.equal(code.data, original);
  assert.ok(passkey.focused);
});

test('cancellation, lost capture, escape and outside drops restore the committed policy', () => {
  for (const stop of ['pointercancel', 'lostpointercapture', 'Escape', 'outside']) {
    const { emit, board, totp, code } = playground();
    const original = code.data;
    emit(totp, 'pointerdown');
    emit(totp, 'pointermove', { clientY: 68 });
    assert.notEqual(code.data, original);
    if (stop === 'Escape') emit(board, 'keydown', { key: stop });
    else if (stop === 'outside') {
      emit(totp, 'pointermove', { clientX: 400 });
      emit(totp, 'pointerup', { clientX: 400 });
    } else emit(totp, stop);
    assert.equal(totp.capture, null);
    assert.equal(code.data, original);
  }
});
