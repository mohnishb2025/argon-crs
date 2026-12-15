import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/glob_parent_vulnerable.mjs';

test('glob_parent_vulnerable', () => {
  assert.equal(run('path/to/*.js'), 'path/to');
});
