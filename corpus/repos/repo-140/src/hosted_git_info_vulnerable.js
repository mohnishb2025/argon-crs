'use strict';
// Generated corpus module: vulnerable use of hosted-git-info@2.8.8 (cjs_destructure).
const { fromUrl: fromUrl_fn } = require('hosted-git-info');

function run(input) {
  return fromUrl_fn(input).user;
}

module.exports = { run };
