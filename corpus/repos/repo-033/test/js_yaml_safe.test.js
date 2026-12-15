'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/js_yaml_safe.js');

test('js_yaml_safe', () => {
  assert.equal(run({ a: 1 }), 'a: 1\n');
});
