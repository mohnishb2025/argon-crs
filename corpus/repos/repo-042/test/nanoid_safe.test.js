'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/nanoid_safe.js');

test('nanoid_safe', () => {
  assert.equal(run(), 64);
});
