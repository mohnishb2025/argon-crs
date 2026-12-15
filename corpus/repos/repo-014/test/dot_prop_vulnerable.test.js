'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/dot_prop_vulnerable.js');

test('dot_prop_vulnerable', () => {
  assert.equal(run({ a: { b: 3 } }), 3);
});
