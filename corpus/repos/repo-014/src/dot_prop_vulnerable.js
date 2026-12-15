'use strict';
// Generated corpus module: vulnerable use of dot-prop@4.2.0 (cjs_namespace).
const lib = require('dot-prop');

function run(input) {
  return lib.get(input, 'a.b');
}

module.exports = { run };
