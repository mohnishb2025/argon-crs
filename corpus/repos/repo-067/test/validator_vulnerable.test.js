'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/validator_vulnerable.js');

test('validator_vulnerable', () => {
  assert.equal(run('a@b.co'), true);
  assert.equal(run('nope'), false);
});
