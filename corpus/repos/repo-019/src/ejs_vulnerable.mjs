// Generated corpus module: vulnerable use of ejs@3.1.6 (esm_default).
import lib from 'ejs';

export function run(input) {
  return lib.render('<p><%= name %></p>', input);
}
