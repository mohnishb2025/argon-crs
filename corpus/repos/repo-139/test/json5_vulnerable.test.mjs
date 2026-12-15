import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/json5_vulnerable.mjs';

test('json5_vulnerable', () => {
  assert.deepEqual(run("{a: 1, b: 'x',}"), { a: 1, b: 'x' });
});
