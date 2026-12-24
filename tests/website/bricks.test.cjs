const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { describe, initial, move } = require('../../docs/javascripts/bricks.js');

test('the initial Python policy matches both static examples', () => {
  for (const file of ['README.md', 'docs/index.md']) {
    assert.ok(fs.readFileSync(file, 'utf8').includes(describe(initial).python));
  }
});

test('moving TOTP past the join requires it after either first factor', () => {
  const view = describe(move(initial, 'totp', 'both'));
  assert.equal(view.python, 'policy = Sequence(\n    AnyOf(passkey, password),\n    totp,\n)\n');
  assert.match(view.caption, /Both paths require/);
  assert.equal(view.positions.passkey[0], view.positions.password[0]);
  assert.ok(view.positions.totp[0] > view.positions.password[0]);
});

test('moving the code to the upper path keeps the diagram, caption and code in sync', () => {
  const view = describe(move(initial, 'totp', 'top'));
  assert.equal(view.python, 'policy = AnyOf(\n    Sequence(passkey, totp),\n    password,\n)\n');
  assert.match(view.caption, /password, or use a passkey followed/);
  assert.equal(view.positions.passkey[1], view.positions.totp[1]);
});

test('tapping TOTP cycles through all three placements without changing the first factors', () => {
  let state = initial;
  for (const code of ['both', 'top', 'bottom']) {
    state = move(state, 'totp');
    assert.deepEqual(state, { top: 'passkey', code });
  }
});

test('swapping the first factors preserves the code position', () => {
  for (const code of ['top', 'both', 'bottom']) {
    const start = { ...initial, code };
    const swapped = move(start, 'password', 'top');
    assert.deepEqual(swapped, move(start, 'passkey', 'bottom'));
    assert.deepEqual(swapped, { top: 'password', code });
    assert.deepEqual(move(swapped, 'password'), start);
    assert.deepEqual(move(swapped, 'password', 'top'), swapped);
    assert.deepEqual(describe(start).positions.totp, describe(swapped).positions.totp);
  }
});
