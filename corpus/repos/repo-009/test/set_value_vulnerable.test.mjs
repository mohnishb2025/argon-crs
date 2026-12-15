import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/set_value_vulnerable.mjs';

test('set_value_vulnerable', () => {
  assert.deepEqual(run('a.b'), { a: { b: 1 } });
});
