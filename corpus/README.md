# Evaluation corpus

Synthetic Node.js repositories for training and evaluating the remediation policy. They are generated, not collected: results on them say how the policy does on this corpus, not on real-world projects.

## What is here

| Path | What it is |
| --- | --- |
| `scenarios/*.toml` | 32 hand-written scenarios. Each names a real npm package at a version with real OSV advisories, and short code that uses it. |
| `repos/repo-NNN/` | 150 generated repositories. Each declares 1-3 of the scenario packages, has its own `node --test` tests, and a `package-lock.json`. |
| `truth.jsonl` | Ground truth per (repository, package): imported or not, which functions are called, and whether a vulnerable function is called. Kept outside the repository folders so the agent never reads it. |
| `splits.json` | `train` (84 repos), `heldout_repo` (36 repos, same packages as train), `heldout_package` (30 repos that use only the 11 packages listed in `heldout_packages`, never seen in training). |
| `outcomes.jsonl` | Measured result of every valid action on every decision, from the Docker sandbox. Produced by `argon corpus outcomes`. |
| `excluded.json` | Repositories whose own tests failed before any change; they are left out. |

## How each repository is built

For each package, the generator picks one usage variant:

- `vulnerable`: calls a function an advisory names (from `data/vulnerable_symbols.json`)
- `safe`: imports the package but calls only functions no advisory names
- `legacy`: calls an API a later major version removed (js-yaml `safeLoad`, calling `marked` directly)
- `declared_only`: listed in `package.json`, never imported

and one import style: `require` with a namespace, `require` with destructuring, ESM default import, or ESM named import.

Whether an upgrade breaks a repository is never assumed. It is measured by running the repository's tests after the change.

## Rebuild

```bash
argon corpus generate --scenarios corpus/scenarios --out corpus --n 150 --seed 2026
argon corpus lockfiles --corpus corpus          # npm, lockfile only, --ignore-scripts
argon corpus snapshot --corpus corpus --out data/snapshots/<date>
argon corpus outcomes --corpus corpus --snapshot-dir data/snapshots/<date>   # needs Docker, hours
```

Lockfiles are generated with `npm install --package-lock-only --ignore-scripts`, which resolves versions without running any package code.
