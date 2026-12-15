import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/minimatch_vulnerable.mjs';

test('minimatch_vulnerable', () => {
  assert.equal(run('a.js'), true);
  assert.equal(run('a.ts'), false);
});
