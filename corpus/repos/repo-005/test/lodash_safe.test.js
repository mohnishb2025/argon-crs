'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/lodash_safe.js');

test('lodash_safe', () => {
  assert.deepEqual(run([1, 2, 3]), [[1, 2], [3]]);
});
