'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/moment_safe.js');

test('moment_safe', () => {
  assert.equal(run(90), 1.5);
});
