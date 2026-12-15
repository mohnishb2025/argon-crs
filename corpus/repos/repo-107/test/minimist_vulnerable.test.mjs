import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/minimist_vulnerable.mjs';

test('minimist_vulnerable', () => {
  assert.deepEqual(run(['--port', '8080', 'file.txt']), { _: ['file.txt'], port: 8080 });
});
