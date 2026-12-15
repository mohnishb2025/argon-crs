import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/ansi_regex_vulnerable.mjs';

test('ansi_regex_vulnerable', () => {
  assert.equal(run('\u001B[4mcake\u001B[0m'), 'cake');
});
