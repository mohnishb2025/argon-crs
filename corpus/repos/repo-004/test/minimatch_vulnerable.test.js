'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/minimatch_vulnerable.js');

test('minimatch_vulnerable', () => {
  assert.equal(run('a.js'), true);
  assert.equal(run('a.ts'), false);
});
