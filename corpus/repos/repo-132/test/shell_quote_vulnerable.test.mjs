import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/shell_quote_vulnerable.mjs';

test('shell_quote_vulnerable', () => {
  assert.equal(run(['a', 'b c']), "a 'b c'");
});
