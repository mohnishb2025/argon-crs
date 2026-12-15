'use strict';
// Generated corpus module: safe use of xml2js@0.4.23 (cjs_destructure).
const { Builder: Builder_fn } = require('xml2js');

function run(input) {
  return new Builder_fn({ headless: true, renderOpts: { pretty: false } }).buildObject(input);
}

module.exports = { run };
