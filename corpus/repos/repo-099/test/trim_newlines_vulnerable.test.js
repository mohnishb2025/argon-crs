'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/trim_newlines_vulnerable.js');

test('trim_newlines_vulnerable', () => {
  assert.equal(run('\nab\n\n'), '\nab');
});
