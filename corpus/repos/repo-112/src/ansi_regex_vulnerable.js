'use strict';
// Generated corpus module: vulnerable use of ansi-regex@5.0.0 (cjs_namespace).
const lib = require('ansi-regex');

function run(input) {
  return input.replace(lib(), '');
}

module.exports = { run };
