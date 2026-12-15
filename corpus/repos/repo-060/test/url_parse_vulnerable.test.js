'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { run } = require('../src/url_parse_vulnerable.js');

test('url_parse_vulnerable', () => {
  assert.equal(run('https://example.com:8080/a?b=1'), 'example.com');
});
