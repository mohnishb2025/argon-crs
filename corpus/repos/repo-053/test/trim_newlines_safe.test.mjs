import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/trim_newlines_safe.mjs';

test('trim_newlines_safe', () => {
  assert.equal(run('\n\nab\n'), 'ab\n');
});
