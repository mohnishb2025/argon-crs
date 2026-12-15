import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/underscore_vulnerable.mjs';

test('underscore_vulnerable', () => {
  assert.equal(run({ name: 'Bo' }), 'Hi Bo');
});
