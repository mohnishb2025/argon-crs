'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/marked_legacy.js');

test('marked_legacy', () => {
  assert.equal(run('# Hi'), '<h1 id="hi">Hi</h1>\n');
});
