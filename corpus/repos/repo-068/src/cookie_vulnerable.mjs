// Generated corpus module: vulnerable use of cookie@0.4.0 (esm_default).
import lib from 'cookie';

export function run(input) {
  return lib.serialize('sid', input, { httpOnly: true });
}
