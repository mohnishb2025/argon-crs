import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/json5_safe.mjs';

test('json5_safe', () => {
  assert.equal(run({ a: 1 }), '{a:1}');
});
