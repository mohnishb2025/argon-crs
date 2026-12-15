'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/jsonwebtoken_safe.js');

test('jsonwebtoken_safe', () => {
  assert.deepEqual(run({ sub: 'u1' }), { sub: 'u1' });
});
