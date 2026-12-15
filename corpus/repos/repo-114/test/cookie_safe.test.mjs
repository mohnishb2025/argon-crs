import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/cookie_safe.mjs';

test('cookie_safe', () => {
  assert.deepEqual(run('a=1; b=2'), { a: '1', b: '2' });
});
