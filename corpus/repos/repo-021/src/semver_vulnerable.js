'use strict';
// Generated corpus module: vulnerable use of semver@5.7.1 (cjs_destructure).
const { satisfies: satisfies_fn } = require('semver');

function run(input) {
  return satisfies_fn(input, '^1.2.0');
}

module.exports = { run };
