'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/nanoid_vulnerable.js');

test('nanoid_vulnerable', () => {
  assert.equal(run(10), 10);
});
