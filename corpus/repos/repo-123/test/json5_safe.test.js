'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/json5_safe.js');

test('json5_safe', () => {
  assert.equal(run({ a: 1 }), '{a:1}');
});
