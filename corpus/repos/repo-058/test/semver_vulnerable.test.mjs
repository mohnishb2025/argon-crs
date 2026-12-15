import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/semver_vulnerable.mjs';

test('semver_vulnerable', () => {
  assert.equal(run('1.4.0'), true);
  assert.equal(run('2.0.0'), false);
});
