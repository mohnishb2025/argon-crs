'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/cookie_safe.js');

test('cookie_safe', () => {
  assert.deepEqual(run('a=1; b=2'), { a: '1', b: '2' });
});
