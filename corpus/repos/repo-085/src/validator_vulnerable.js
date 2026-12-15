'use strict';
// Generated corpus module: vulnerable use of validator@13.6.0 (cjs_destructure).
const { isEmail: isEmail_fn } = require('validator');

function run(input) {
  return isEmail_fn(input);
}

module.exports = { run };
