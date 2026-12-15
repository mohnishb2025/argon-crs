import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/jsonwebtoken_vulnerable.mjs';

test('jsonwebtoken_vulnerable', () => {
  assert.deepEqual(run({ sub: 'u1' }), { sub: 'u1' });
});
