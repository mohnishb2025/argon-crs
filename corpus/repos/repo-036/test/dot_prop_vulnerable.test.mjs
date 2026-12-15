import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/dot_prop_vulnerable.mjs';

test('dot_prop_vulnerable', () => {
  assert.equal(run({ a: { b: 3 } }), 3);
});
