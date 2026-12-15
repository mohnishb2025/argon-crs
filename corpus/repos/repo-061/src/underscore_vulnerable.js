'use strict';
// Generated corpus module: vulnerable use of underscore@1.12.0 (cjs_destructure).
const { template: template_fn } = require('underscore');

function run(input) {
  return template_fn('Hi <%= name %>')(input);
}

module.exports = { run };
