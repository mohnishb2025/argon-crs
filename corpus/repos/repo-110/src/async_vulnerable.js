'use strict';
// Generated corpus module: vulnerable use of async@2.6.3 (cjs_destructure).
const { mapValues: mapValues_fn } = require('async');

async function run(input) {
  return new Promise((resolve, reject) => mapValues_fn(input, (v, k, cb) => cb(null, v * 2), (err, out) => (err ? reject(err) : resolve(out))));
}

module.exports = { run };
