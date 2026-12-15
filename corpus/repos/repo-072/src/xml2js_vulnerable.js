'use strict';
// Generated corpus module: vulnerable use of xml2js@0.4.23 (cjs_destructure).
const { parseString: parseString_fn } = require('xml2js');

async function run(input) {
  return new Promise((resolve, reject) => parseString_fn(input, (err, out) => (err ? reject(err) : resolve(out))));
}

module.exports = { run };
