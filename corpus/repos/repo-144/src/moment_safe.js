'use strict';
// Generated corpus module: safe use of moment@2.29.1 (cjs_namespace).
const lib = require('moment');

function run(input) {
  return lib.duration(input, 'minutes').asHours();
}

module.exports = { run };
