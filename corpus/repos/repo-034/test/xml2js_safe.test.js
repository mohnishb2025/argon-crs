'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/xml2js_safe.js');

test('xml2js_safe', () => {
  assert.equal(run({ a: { b: '1' } }), '<a><b>1</b></a>');
});
