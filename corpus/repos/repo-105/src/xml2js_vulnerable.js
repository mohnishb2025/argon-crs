'use strict';
// Generated corpus module: vulnerable use of xml2js@0.4.23 (cjs_namespace).
const lib = require('xml2js');

async function run(input) {
  return new Promise((resolve, reject) => lib.parseString(input, (err, out) => (err ? reject(err) : resolve(out))));
}

module.exports = { run };
