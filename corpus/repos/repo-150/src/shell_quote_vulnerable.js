'use strict';
// Generated corpus module: vulnerable use of shell-quote@1.7.2 (cjs_destructure).
const { quote: quote_fn } = require('shell-quote');

function run(input) {
  return quote_fn(input);
}

module.exports = { run };
