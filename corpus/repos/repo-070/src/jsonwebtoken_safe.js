'use strict';
// Generated corpus module: safe use of jsonwebtoken@8.5.1 (cjs_destructure).
const { decode: decode_fn, sign: sign_fn } = require('jsonwebtoken');

function run(input) {
  return decode_fn(sign_fn(input, 'secret-key-0123456789', { noTimestamp: true }));
}

module.exports = { run };
