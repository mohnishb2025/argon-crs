'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/glob_parent_vulnerable.js');

test('glob_parent_vulnerable', () => {
  assert.equal(run('path/to/*.js'), 'path/to');
});
