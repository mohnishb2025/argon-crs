'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/underscore_safe.js');

test('underscore_safe', () => {
  assert.deepEqual(run([1, 1, 2]), [1, 2]);
});
