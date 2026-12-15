'use strict';
// Generated corpus module: vulnerable use of hosted-git-info@2.8.8 (cjs_namespace).
const lib = require('hosted-git-info');

function run(input) {
  return lib.fromUrl(input).user;
}

module.exports = { run };
