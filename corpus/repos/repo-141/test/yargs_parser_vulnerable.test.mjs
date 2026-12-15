import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/yargs_parser_vulnerable.mjs';

test('yargs_parser_vulnerable', () => {
  assert.equal(run(['--port', '3000']), 3000);
});
