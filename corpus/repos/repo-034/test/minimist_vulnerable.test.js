'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/minimist_vulnerable.js');

test('minimist_vulnerable', () => {
  assert.deepEqual(run(['--port', '8080', 'file.txt']), { _: ['file.txt'], port: 8080 });
});
