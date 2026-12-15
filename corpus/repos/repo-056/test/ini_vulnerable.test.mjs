import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/ini_vulnerable.mjs';

test('ini_vulnerable', () => {
  assert.deepEqual(run('a=1\n[s]\nb=2'), { a: '1', s: { b: '2' } });
});
