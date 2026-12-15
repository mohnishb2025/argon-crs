'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/xml2js_vulnerable.js');

test('xml2js_vulnerable', async () => {
  assert.deepEqual(await run('<a><b>1</b></a>'), { a: { b: ['1'] } });
});
