'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/json5_vulnerable.js');

test('json5_vulnerable', () => {
  assert.deepEqual(run("{a: 1, b: 'x',}"), { a: 1, b: 'x' });
});
