import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/trim_newlines_vulnerable.mjs';

test('trim_newlines_vulnerable', () => {
  assert.equal(run('\nab\n\n'), '\nab');
});
