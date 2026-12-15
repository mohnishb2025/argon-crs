import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/marked_legacy.mjs';

test('marked_legacy', () => {
  assert.equal(run('# Hi'), '<h1 id="hi">Hi</h1>\n');
});
