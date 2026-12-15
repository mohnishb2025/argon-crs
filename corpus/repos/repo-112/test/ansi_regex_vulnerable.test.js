'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/ansi_regex_vulnerable.js');

test('ansi_regex_vulnerable', () => {
  assert.equal(run('\u001B[4mcake\u001B[0m'), 'cake');
});
