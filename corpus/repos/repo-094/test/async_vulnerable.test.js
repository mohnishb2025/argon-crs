'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/async_vulnerable.js');

test('async_vulnerable', async () => {
  assert.deepEqual(await run({ a: 1, b: 2 }), { a: 2, b: 4 });
});
