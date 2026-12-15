import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/validator_vulnerable.mjs';

test('validator_vulnerable', () => {
  assert.equal(run('a@b.co'), true);
  assert.equal(run('nope'), false);
});
