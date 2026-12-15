'use strict';
// Generated corpus module: vulnerable use of nanoid@3.1.20 (cjs_destructure).
const { nanoid: nanoid_fn } = require('nanoid');

function run(input) {
  return nanoid_fn(input).length;
}

module.exports = { run };
