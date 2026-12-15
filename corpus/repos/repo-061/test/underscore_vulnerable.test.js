'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/underscore_vulnerable.js');

test('underscore_vulnerable', () => {
  assert.equal(run({ name: 'Bo' }), 'Hi Bo');
});
