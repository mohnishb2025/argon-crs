'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/shell_quote_vulnerable.js');

test('shell_quote_vulnerable', () => {
  assert.equal(run(['a', 'b c']), "a 'b c'");
});
