'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/ini_vulnerable.js');

test('ini_vulnerable', () => {
  assert.deepEqual(run('a=1\n[s]\nb=2'), { a: '1', s: { b: '2' } });
});
