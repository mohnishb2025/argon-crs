'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/ini_safe.js');

test('ini_safe', () => {
  assert.equal(run({ a: '1' }), 'a=1\n');
});
