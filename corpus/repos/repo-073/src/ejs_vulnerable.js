'use strict';
// Generated corpus module: vulnerable use of ejs@3.1.6 (cjs_namespace).
const lib = require('ejs');

function run(input) {
  return lib.render('<p><%= name %></p>', input);
}

module.exports = { run };
