'use strict';
// Generated corpus module: vulnerable use of nanoid@3.1.20 (cjs_namespace).
const lib = require('nanoid');

function run(input) {
  return lib.nanoid(input).length;
}

module.exports = { run };
