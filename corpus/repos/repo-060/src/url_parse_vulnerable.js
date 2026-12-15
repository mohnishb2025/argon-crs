'use strict';
// Generated corpus module: vulnerable use of url-parse@1.5.1 (cjs_namespace).
const lib = require('url-parse');

function run(input) {
  return lib(input).hostname;
}

module.exports = { run };
