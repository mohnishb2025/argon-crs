import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/ini_safe.mjs';

test('ini_safe', () => {
  assert.equal(run({ a: '1' }), 'a=1\n');
});
