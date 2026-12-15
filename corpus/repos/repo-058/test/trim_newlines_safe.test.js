'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/trim_newlines_safe.js');

test('trim_newlines_safe', () => {
  assert.equal(run('\n\nab\n'), 'ab\n');
});
