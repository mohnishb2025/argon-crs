'use strict';
// Generated corpus module: vulnerable use of jsonwebtoken@8.5.1 (cjs_namespace).
const lib = require('jsonwebtoken');

function run(input) {
  const token = lib.sign(input, 'secret-key-0123456789', { algorithm: 'HS256', noTimestamp: true });
  return lib.verify(token, 'secret-key-0123456789');
}

module.exports = { run };
