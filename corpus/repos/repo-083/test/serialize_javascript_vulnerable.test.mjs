import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/serialize_javascript_vulnerable.mjs';

test('serialize_javascript_vulnerable', () => {
  assert.equal(run({ a: 1 }), '{"a":1}');
});
