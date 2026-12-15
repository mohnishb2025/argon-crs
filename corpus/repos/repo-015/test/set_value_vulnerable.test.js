'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/set_value_vulnerable.js');

test('set_value_vulnerable', () => {
  assert.deepEqual(run('a.b'), { a: { b: 1 } });
});
