'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/word_wrap_vulnerable.js');

test('word_wrap_vulnerable', () => {
  assert.deepEqual(run('aaa bbb ccc ddd').split('\n').map((l) => l.trim()), ['aaa bbb', 'ccc ddd']);
});
