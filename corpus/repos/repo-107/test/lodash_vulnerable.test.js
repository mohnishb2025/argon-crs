'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/lodash_vulnerable.js');

test('lodash_vulnerable', () => {
  assert.equal(run({ name: 'Ada' }), 'Hello Ada!');
});
