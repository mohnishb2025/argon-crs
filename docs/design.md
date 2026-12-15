# Design: dependency-vulnerability remediation agent with a learned policy

Status: **approved 2026-12-09**. Branch `rebuild/remediation-policy`.

## Why

The October 2026 hackathon code (`crs-agent-backend/agent-server.js`) does not do what its name says. It hardcodes two advisories, finds imports by string match, always applies one upgrade, and keeps a Q-table that never chooses an action. This rebuild turns it into a tool that does the job for real, so it can be listed publicly. Every public claim (README, résumé) must be backed by code in this repository.

## Goals

1. Scan any small Node.js repository that has a `package-lock.json` and find its vulnerable dependencies from real advisory data.
2. Show, with file and line evidence, whether each vulnerable package is imported and whether a known-vulnerable function is called.
3. Propose candidate fixes, test each one in a locked-down container, and keep only fixes whose tests pass.
4. Choose between candidate fixes with a policy learned from data, and measure that policy against simple baselines on repositories it never saw.
5. Draft a pull request with the evidence. Open it only when tests pass and the user says so.

## Non-goals

- Transitive dependencies. They are reported, not fixed, in v1 (see "Left for later").
- Rewriting application code. No codemods, no "replace this package" action (it needs code changes, and an LLM would end up making the decision).
- Languages other than JavaScript/TypeScript on npm.
- A hosted service or dashboard. The output is a CLI, a JSON result and a Markdown report.

## Anti-goals (failure even if it "works")

- Any number, ID or claim in output or docs that the code did not compute. No fixed summary strings.
- An LLM making a decision. LLMs may only explain findings and draft PR text.
- Calling the learner "reinforcement learning" when it is a one-step choice.
- Reporting an evaluation that hides a loss to a baseline.
- Running untrusted repository code outside the sandbox.

## Constraints

- No secrets in code, logs or output. OSV.dev, the npm registry and the CISA KEV feed need no keys.
- Nothing pushed, no PRs opened, no remote branches deleted, no repo rename without the user's OK each time.
- Warn before anything that costs money (LLM calls, large CI use).
- **Docker is not installed on this machine** (checked 2026-12-09: no `docker` command, WSL has no distribution). The sandbox needs it. See open question 1.
- Advisory data changes. On 2026-12-09, `js-yaml@3.13.0` matched six OSV advisories, not one; five of them are from 2025-2026. Evaluation must use a frozen snapshot.

## How it works

```text
package-lock.json ──> OSV querybatch ──> advisories per package@version
                                         (+ npm registry versions, + KEV flag)
source files ──────> @babel/parser ────> reachability per package
                                         (not imported / imported / vulnerable function called)
both ──────────────> candidate actions ─> policy ranks them
                                         │
                        sandbox: install (network, no scripts) ─> test (no network)
                                         │
                     result JSON + Markdown report ─> optional PR draft (user OK to open)
```

### 1. Advisories (real data)

- Parse `package-lock.json` (lockfile v1, v2 and v3). Mark each package direct or transitive, prod or dev.
- `POST https://api.osv.dev/v1/querybatch` with every `name@version`. Follow `next_page_token`. Fetch each advisory with `GET /v1/vulns/{id}`.
- From each advisory: ID, aliases (CVE if any), summary, severity (CVSS vector when present, else the GHSA level in `database_specific.severity`), and the `affected[].ranges` events.
- Fixed versions come only from those ranges. "Lowest fixing version" means the lowest published version that is outside every affected range of every advisory on that package.
- npm registry packument (`https://registry.npmjs.org/<name>`) gives published versions, `latest`, deprecation, `engines`, and whether a version is ESM-only.
- CISA KEV JSON feed: flag an advisory when one of its CVE aliases is in the catalog. Expect this to be rare for npm packages; it is shown in the report, not used by the learner.
- Two modes: `live` (fetch and cache on disk) and `snapshot` (read a dated JSON file committed to the repo). The corpus evaluation uses snapshot mode only.

### 2. Reachability (real parse)

- A small Node helper (`tools/reach/`) parses every `.js/.cjs/.mjs/.jsx/.ts/.tsx` file with `@babel/parser` and walks the tree.
- It resolves `require('x')`, `require('x/sub')`, `import x from`, `import { a as b } from`, `import * as`, `await import('x')`, simple destructuring (`const { load } = require('js-yaml')`) and member calls on the bound name (`yaml.load(...)`).
- Levels per package: `not_imported`, `imported`, `vulnerable_call`. The third level needs to know which function an advisory is about. OSV npm entries do not carry that data (checked: `ecosystem_specific` is empty on GHSA-8j8c-7jfh-h6hx), so it comes from a small hand-written file `data/vulnerable_symbols.json`, one entry per advisory with a link to its source. Where there is no entry, the level stops at `imported`, and the report says "import-level reachability".
- Not handled, and stated as such: computed module names, re-exports through other files, calls made by other packages. The analysis can say "imported" when the vulnerable code is never reached, and it can miss calls made through aliases it does not track.
- Its accuracy is measured against corpus ground truth (precision and recall per level) and reported.

### 3. Candidate actions (one decision per vulnerable direct dependency)

| Action | What it changes | Valid when |
| --- | --- | --- |
| `bump_min_same_major` | pin the lowest fixing version in the current major | such a version exists |
| `bump_min_fix` | pin the lowest fixing version in any major | a fix exists |
| `bump_latest` | pin `latest` | `latest` is a fix |
| `remove_unused` | delete the dependency | analyzer finds no import anywhere |
| `suppress` | no change; record a "not reachable" note with evidence | level is `not_imported`, or `imported` with a curated symbol list that is never called |

Invalid actions are masked. If two actions resolve to the same version they are merged.

### 4. Sandbox (adapted from `weightsbiases_coreweave_hack/src/repair_loop/sandbox.py`)

Each candidate runs on a fresh copy of the repo, in two containers from one pinned image (`node:22-slim` by digest, non-root user):

1. **Install.** Network on. `npm install --package-lock-only --ignore-scripts` to update the lockfile, then `npm ci --ignore-scripts`. No package or repository code runs in this step.
2. **Test.** `--network none`, `--read-only` root, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--user 65534:65534`, `--pids-limit`, `--memory`, `--cpus`, tmpfs `/tmp`, wall-clock timeout. Runs the repo's `npm test`.

Recorded per run: install exit code, test exit code, duration, log tails, lockfile diff size, and whether a re-scan of the new lockfile still finds the advisories. Because install scripts are skipped, packages with native addons are not supported; the tool reports them as "cannot verify".

### 5. Corpus

- 120-160 small repos, **generated** by `corpus/generate.py` from about 25 hand-written scenario files. A scenario names a package, a vulnerable version, code that calls the vulnerable function, code that uses only safe functions, and tests.
- Each repo combines 1-3 scenarios with a reachability variant (calls the vulnerable function / imports but uses safe functions / declared but never imported) and a code-style variant (CommonJS, ESM, destructuring, alias). This also exercises the reachability analyzer.
- Breaking cases come from real API changes, for example `js-yaml` 3 to 4 removed `safeLoad`. Whether a given upgrade breaks a given repo is **measured** by running it, never assumed. The generator's assumptions are only used to make sure such cases are likely to exist.
- Lockfiles and the OSV/npm snapshots are committed, so results can be reproduced. Generated repos are labelled as synthetic in every report.
- Split: about 70% train, 30% held-out, by repo, seeded. In addition, about one third of the scenario packages appear only in held-out repos, to test whether the policy generalises beyond packages it has seen.
- Outcome table: every valid action on every decision is run once in the sandbox and stored in `corpus/outcomes.jsonl`. Estimate: about 150 repos x 2 decisions x 4 actions x 15 s = roughly 5 hours of local Docker time, once. No money.

### 6. Environment and learner

- One step per decision, so this is a **contextual bandit**, and it is called that (or "learned remediation policy").
- Context (all known before any test runs): max severity, number of advisories, reachability level, number of call sites and distinct functions used, prod/dev, and per action: semver distance (patch/minor/major), target ESM-only, target `engines.node` above the container's Node.
- Reward (weights in config, sensitivity reported):
  - install or tests fail: -1
  - tests pass and the package's advisories are gone: +1, minus 0.1 for a minor bump, 0.3 for a major bump, and a small amount per lockfile package changed
  - `remove_unused` with passing tests: +1
  - `suppress`: +0.3 if the package is truly unreachable (corpus ground truth), -1 if it is reachable
- Learner: LinUCB (disjoint arms, numpy). Trained online over train decisions, seeing only the reward of the action it chose (the outcome table supplies it). Evaluated greedily on held-out decisions.
- In the real pipeline the policy's ranking sets the order in which actions are tested, with a budget of k test runs (default 3). The first passing action is kept.

### 7. Evaluation

- Baselines: random valid action; always `bump_min_fix`; always `bump_latest`; rule-based (remove/suppress if not imported, else `bump_min_same_major`, else `bump_min_fix`); oracle (best action per decision, an upper bound).
- Metrics on held-out: mean reward, fix rate at first try, test-break rate, unsafe-suppress rate, mean test runs to the first passing fix. 20 seeds, 95% bootstrap intervals, both splits (repo held-out, package held-out).
- `docs/evaluation.md` is generated from the results and its numbers copied into the README. If the learner does not beat the rule-based baseline, the README says so.

### 8. LLM use

- Optional `--explain` writes a plain-English summary and PR text from the structured result. Off by default. It never changes a decision. It prints which model it will call and asks before calling (costs money).
- Without it, the PR body is a template filled from the result.

### 9. Pull requests

- `argon fix <repo>` writes the patch and a PR body to disk. `--open-pr` opens one with `gh`, only if the final combined patch passes tests in the sandbox. Body: advisories with OSV links, reachability evidence (file:line), each action's policy score and test result, test log tail, lockfile change summary.

### 10. Clean-up

- Remove the hackathon server, dashboard, Q-table, model benchmark, Cloud Run Dockerfile and Turbopack scan files from the tree. They stay in git history; a local tag `hackathon-2026-10` marks the last hackathon commit (pushing the tag needs the user's OK).
- Remove every `CVE-2019-10766` label and every fixed summary string.
- `acme-checkout-service/` stays as the first end-to-end fixture.
- Planned only, each needing the user's OK: rename the GitHub repo away from `rl-environment` (suggestions: `argon-crs`, `npm-remediation-agent`); delete the 18 `crs/*` remote branches; close PR #3.

## Approaches considered

| | A. Python core + Node parser helper (recommended) | B. All Node/TypeScript | C. All Python, tree-sitter parser |
| --- | --- | --- | --- |
| Parser | `@babel/parser`, the reference JS parser | same | tree-sitter grammar; less faithful on edge syntax |
| Learner and eval | numpy, pytest; normal for ML roles | hand-rolled linear algebra | numpy, pytest |
| Sandbox | reuse `sandbox.py` pattern almost directly | rewrite | reuse |
| Cost | two languages; Node helper called as a subprocess with JSON out | one language | one language, but parser quality risk |

A is the pick: the decision code and evaluation are the part recruiters for ML roles will read, and the user named Babel or acorn for parsing. B keeps one language but makes the learner and statistics awkward. C saves a subprocess but swaps the parser the user asked for.

## Layout (proposed)

```text
pyproject.toml
src/argon_crs/   lockfile.py advisories.py registry.py kev.py reachability.py
                 actions.py sandbox.py env.py policy/{linucb,baselines}.py
                 evaluate.py report.py pr.py explain.py cli.py
tools/reach/     package.json (pinned @babel/parser), reach.js, tests (node --test)
sandbox/         Dockerfile (pinned node:22-slim, non-root)
corpus/          scenarios/*.yaml  generate.py  repos/  outcomes.jsonl  splits.json
data/            osv-snapshot-<date>.json  npm-snapshot-<date>.json  vulnerable_symbols.json
tests/           pytest (network calls replaced by recorded fixtures)
docs/            design.md  evaluation.md
```

## Milestones

1. Scanner: lockfile, OSV, registry, KEV, snapshot mode; hardcoded strings and wrong IDs removed.
2. Reachability helper and its tests.
3. Actions, sandbox, `argon scan` / `argon fix` end to end on `acme-checkout-service`.
4. Corpus generator, splits, outcome table (needs Docker).
5. Environment, LinUCB, baselines, evaluation report.
6. PR drafting, optional explain step, README rewrite, clean-up plan for approval.

## Decisions on the open questions (2026-12-09)

1. Docker: the user installs Docker Desktop. No non-container runner is built. Tests that need Docker skip until it is running.
2. Old hackathon files: removed from the tree as in section 10, after the modified `crs-agent-backend/rl-memory.json` is copied to a backup outside the repository. The untracked demo video is not touched.

## Peer-dependency check (2026-12-12)

On real repositories 25 of 30 failed upgrades failed at install with npm `ERESOLVE`, and the corpus had none. `src/argon_crs/peers.py` predicts these from the lockfile and each version's `peerDependencies` (fetched from the registry per version and frozen in `peers.json`). It feeds two policy features, a baseline (`rule+peers`, also the CLI default) and the report. Candidates it flags are tried last, not skipped, so a wrong prediction costs a run, not a fix. Because the corpus cannot teach these features, the real-world evaluation also trains LinUCB on the corpus plus the other real repositories, one held out at a time. A `legacy-peer-deps` retry for trees that already conflict was considered and not built: it changes how npm resolves the whole tree (peers are no longer installed or checked), so the tested lockfile would differ from what the project's own npm settings produce in more than the one package. The report names the conflict instead.

## Left for later

Transitive fixes through `overrides`; code-changing fixes; other ecosystems; a genuinely multi-step formulation (for example, choosing the next action after seeing a test failure).
