import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/xml2js_vulnerable.mjs';

test('xml2js_vulnerable', async () => {
  assert.deepEqual(await run('<a><b>1</b></a>'), { a: { b: ['1'] } });
});
