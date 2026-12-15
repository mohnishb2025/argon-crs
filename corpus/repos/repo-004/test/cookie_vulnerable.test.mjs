import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/cookie_vulnerable.mjs';

test('cookie_vulnerable', () => {
  assert.equal(run('abc'), 'sid=abc; HttpOnly');
});
