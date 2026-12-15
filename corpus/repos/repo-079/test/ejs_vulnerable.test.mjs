import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/ejs_vulnerable.mjs';

test('ejs_vulnerable', () => {
  assert.equal(run({ name: 'x' }), '<p>x</p>');
});
