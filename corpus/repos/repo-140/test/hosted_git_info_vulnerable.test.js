'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/hosted_git_info_vulnerable.js');

test('hosted_git_info_vulnerable', () => {
  assert.equal(run('https://github.com/npm/cli.git'), 'npm');
});
