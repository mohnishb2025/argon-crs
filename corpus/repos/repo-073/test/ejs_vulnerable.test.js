'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/ejs_vulnerable.js');

test('ejs_vulnerable', () => {
  assert.equal(run({ name: 'x' }), '<p>x</p>');
});
