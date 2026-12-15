'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/semver_vulnerable.js');

test('semver_vulnerable', () => {
  assert.equal(run('1.4.0'), true);
  assert.equal(run('2.0.0'), false);
});
