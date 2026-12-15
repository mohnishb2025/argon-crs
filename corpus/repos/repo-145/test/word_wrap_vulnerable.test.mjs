import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/word_wrap_vulnerable.mjs';

test('word_wrap_vulnerable', () => {
  assert.deepEqual(run('aaa bbb ccc ddd').split('\n').map((l) => l.trim()), ['aaa bbb', 'ccc ddd']);
});
