'use strict';
// Generated corpus module: vulnerable use of dot-prop@4.2.0 (cjs_destructure).
const { get: get_fn } = require('dot-prop');

function run(input) {
  return get_fn(input, 'a.b');
}

module.exports = { run };
