'use strict';
// Generated corpus module: vulnerable use of minimatch@3.0.4 (cjs_namespace).
const lib = require('minimatch');

function run(input) {
  return lib(input, '*.js');
}

module.exports = { run };
