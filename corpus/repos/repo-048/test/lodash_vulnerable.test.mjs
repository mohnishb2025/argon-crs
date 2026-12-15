import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/lodash_vulnerable.mjs';

test('lodash_vulnerable', () => {
  assert.equal(run({ name: 'Ada' }), 'Hello Ada!');
});
