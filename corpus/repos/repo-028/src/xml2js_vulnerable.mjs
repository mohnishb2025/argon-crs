// Generated corpus module: vulnerable use of xml2js@0.4.23 (esm_default).
import lib from 'xml2js';

export async function run(input) {
  return new Promise((resolve, reject) => lib.parseString(input, (err, out) => (err ? reject(err) : resolve(out))));
}
