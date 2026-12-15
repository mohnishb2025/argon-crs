import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/url_parse_vulnerable.mjs';

test('url_parse_vulnerable', () => {
  assert.equal(run('https://example.com:8080/a?b=1'), 'example.com');
});
