'use strict';
// Generated corpus module: vulnerable use of validator@13.6.0 (cjs_namespace).
const lib = require('validator');

function run(input) {
  return lib.isEmail(input);
}

module.exports = { run };
