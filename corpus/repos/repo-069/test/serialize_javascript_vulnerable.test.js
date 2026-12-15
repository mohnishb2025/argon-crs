'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/serialize_javascript_vulnerable.js');

test('serialize_javascript_vulnerable', () => {
  assert.equal(run({ a: 1 }), '{"a":1}');
});
