// Generated corpus module: vulnerable use of semver@5.7.1 (esm_default).
import lib from 'semver';

export function run(input) {
  return lib.satisfies(input, '^1.2.0');
}
