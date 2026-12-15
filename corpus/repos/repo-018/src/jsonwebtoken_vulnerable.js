'use strict';
// Generated corpus module: vulnerable use of jsonwebtoken@8.5.1 (cjs_destructure).
const { sign: sign_fn, verify: verify_fn } = require('jsonwebtoken');

function run(input) {
  const token = sign_fn(input, 'secret-key-0123456789', { algorithm: 'HS256', noTimestamp: true });
  return verify_fn(token, 'secret-key-0123456789');
}

module.exports = { run };
