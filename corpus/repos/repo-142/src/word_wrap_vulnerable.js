'use strict';
// Generated corpus module: vulnerable use of word-wrap@1.2.3 (cjs_namespace).
const lib = require('word-wrap');

function run(input) {
  return lib(input, { width: 10, indent: '' });
}

module.exports = { run };
