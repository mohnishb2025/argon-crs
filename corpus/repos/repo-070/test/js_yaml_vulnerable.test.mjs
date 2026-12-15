import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/js_yaml_vulnerable.mjs';

test('js_yaml_vulnerable', () => {
  assert.deepEqual(run('a: 1\nb: [x, y]'), { a: 1, b: ['x', 'y'] });
});
