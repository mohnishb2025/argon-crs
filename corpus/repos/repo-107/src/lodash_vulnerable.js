'use strict';
// Generated corpus module: vulnerable use of lodash@4.17.15 (cjs_destructure).
const { template: template_fn } = require('lodash');

function run(input) {
  return template_fn('Hello <%= name %>!')(input);
}

module.exports = { run };
