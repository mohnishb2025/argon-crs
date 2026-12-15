// Generated corpus module: vulnerable use of semver@5.7.1 (esm_named).
import { satisfies as satisfies_fn } from 'semver';

export function run(input) {
  return satisfies_fn(input, '^1.2.0');
}
