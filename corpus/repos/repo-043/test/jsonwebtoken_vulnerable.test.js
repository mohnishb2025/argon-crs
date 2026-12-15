'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/jsonwebtoken_vulnerable.js');

test('jsonwebtoken_vulnerable', () => {
  assert.deepEqual(run({ sub: 'u1' }), { sub: 'u1' });
});
