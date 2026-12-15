'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/semver_safe.js');

test('semver_safe', () => {
  assert.equal(run('1.2.3'), '1.2.3');
  assert.equal(run('nope'), null);
});
