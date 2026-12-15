'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/js_yaml_vulnerable.js');

test('js_yaml_vulnerable', () => {
  assert.deepEqual(run('a: 1\nb: [x, y]'), { a: 1, b: ['x', 'y'] });
});
