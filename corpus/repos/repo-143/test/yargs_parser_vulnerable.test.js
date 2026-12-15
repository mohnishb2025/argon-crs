'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/yargs_parser_vulnerable.js');

test('yargs_parser_vulnerable', () => {
  assert.equal(run(['--port', '3000']), 3000);
});
