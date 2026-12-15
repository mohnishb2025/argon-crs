import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/qs_vulnerable.mjs';

test('qs_vulnerable', () => {
  assert.deepEqual(run('a=1&b=2'), { a: '1', b: '2' });
});
