'use strict';
// Generated corpus module: vulnerable use of set-value@2.0.0 (cjs_namespace).
const lib = require('set-value');

function run(input) {
  const obj = {};
  lib(obj, input, 1);
  return obj;
}

module.exports = { run };
