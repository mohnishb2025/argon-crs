# Remediation Agent Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the hackathon demo with a CLI that finds vulnerable npm dependencies from OSV data, checks reachability with a real parser, tests candidate fixes in a Docker sandbox, ranks fixes with a LinUCB contextual bandit, and reports an honest held-out evaluation against baselines.

**Architecture:** Python package `argon_crs` (src layout) does scanning, fix selection, sandbox orchestration, learning and evaluation. A small Node ESM helper `tools/reach/reach.mjs` parses JS/TS with `@babel/parser` and returns imports and calls as JSON. A generated synthetic corpus plus a measured outcome table drive training and evaluation offline.

**Tech Stack:** Python 3.12, numpy, pytest (stdlib `urllib`, `tomllib`, `json`; no other runtime deps). Node 22+ with `@babel/parser@8.1.6` pinned exactly. Docker with a pinned `node:22-slim` image.

**Spec:** `docs/design.md`

## Global Constraints

- Every advisory ID, version, severity and number in output comes from OSV, the npm registry, KEV or a measured run. No fixed summary strings. No `CVE-2019-10766` anywhere.
- Decisions are made in code only. No LLM call in any decision path.
- The learner is called a "contextual bandit" or "learned remediation policy", never RL.
- Tests never touch the network: HTTP goes through an injected `Transport`, tests use recorded JSON fixtures under `tests/fixtures/`.
- No secrets read, logged or written. Do not open `.env` files.
- Untrusted repository code runs only in the sandbox test step (`--network none`). Install steps always pass `--ignore-scripts`.
- Nothing is pushed and no PR is opened by any test or task. `open_pr` requires an explicit `confirm=True`.
- Do not stage `crs-agent-backend/rl-memory.json` or `crs-agent-backend/argon_crs_60s_demo_narrated.mp4` until the user answers open question 2 in the design.
- Python venv at `.venv/` (gitignored). Run tests with `.venv/Scripts/python -m pytest`.
- Pytest markers: `node` (needs `tools/reach/node_modules`), `docker` (needs a running Docker daemon). Both skip cleanly when unavailable.

## Review Focus

1. **A source file Babel cannot parse** (Flow, odd decorators): the import could hide there. Expect `Reachability.complete == False`, and `remove_unused` and `suppress` masked for every package in that repo. Test in Task 7 and Task 8.
2. **Repo without a usable test script** (missing, or npm's default `echo "Error: no test specified" && exit 1`): expect status `cannot_verify`, no fix kept, no PR. Test in Task 10.
3. **Advisory with `last_affected` or no `fixed` event, or `latest` still affected:** expect no bump action that lands on an affected version, and "no fix available" in the report. Test in Task 3 and Task 5.
4. **Lockfile entries that are not registry packages** (`link: true`, `file:`/git `resolved`, npm aliases `npm:other@1.0.0`): expect them skipped or queried under the real package name, never a crash. Test in Task 2.
5. **Prerelease or deprecated versions** as `latest` or as the lowest fix: expect them never chosen. Test in Task 5.

---

## Milestone 1: Scanner

### Task 1: Project scaffold and shared models

**Files:**
- Create: `pyproject.toml`, `src/argon_crs/__init__.py`, `src/argon_crs/models.py`, `src/argon_crs/http.py`, `tests/conftest.py`, `tests/test_models.py`
- Modify: `.gitignore` (add `.venv/`, `__pycache__/`, `*.egg-info/`, `.argon-cache/`, `results/tmp/`)

**Interfaces:**
- Produces (`models.py`, frozen dataclasses):
  - `Dependency(name: str, version: str, direct: bool, dev: bool, lock_path: str)`
  - `Advisory(id: str, aliases: tuple[str, ...], summary: str, severity: str, ranges: tuple[dict, ...], versions: tuple[str, ...], url: str)`; `severity` in `{"LOW","MODERATE","HIGH","CRITICAL","UNKNOWN"}`; `url = f"https://osv.dev/vulnerability/{id}"`
  - `SEVERITY_RANK = {"UNKNOWN": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}`
  - `PackageInfo(name: str, versions: tuple[str, ...], latest: str, deprecated: frozenset[str], esm_only: frozenset[str], engines_node: dict[str, str])`
- Produces (`http.py`): `class Transport(Protocol): def get_json(self, url: str) -> dict; def post_json(self, url: str, body: dict) -> dict`; `UrllibTransport(timeout: float = 30.0, user_agent: str = "argon-crs")`; `FakeTransport(routes: dict[tuple[str, str], dict])` keyed by `("GET"|"POST", url)`, raising `KeyError` on unknown routes.

- [ ] **Step 1:** Create `.venv` and install: `python -m venv .venv` then `.venv/Scripts/python -m pip install -e .[dev]` (`dev` extra = `pytest`). Expected: `argon --help` is not yet required; `import argon_crs` works.
- [ ] **Step 2:** Write `tests/test_models.py::test_severity_rank_orders_levels` asserting `SEVERITY_RANK["CRITICAL"] > SEVERITY_RANK["HIGH"] > SEVERITY_RANK["MODERATE"] > SEVERITY_RANK["LOW"] > SEVERITY_RANK["UNKNOWN"]`, and `test_fake_transport_unknown_route_raises`.
- [ ] **Step 3:** Run, expect FAIL (import error). Implement. Run, expect PASS.
- [ ] **Step 4:** `conftest.py` registers markers `node` and `docker` and skips them when `tools/reach/node_modules` is missing or `docker info` fails.
- [ ] **Step 5:** Commit `feat: scaffold argon_crs package`.

### Task 2: Lockfile parser

**Files:** Create `src/argon_crs/lockfile.py`, `tests/test_lockfile.py`, `tests/fixtures/lock/{v1,v3,v3_alias_link}/package.json` and `package-lock.json`.

**Interfaces:**
- Produces: `parse_lockfile(repo: Path) -> list[Dependency]`; raises `LockfileError` (message names the file) when `package-lock.json` is missing or unparsable.

- [ ] **Step 1: Tests**
  - `test_v3_acme`: copy of `acme-checkout-service` lockfile; result contains `Dependency("js-yaml","3.13.0",direct=True,dev=False,lock_path="node_modules/js-yaml")` and `lodash@4.17.15` direct; `argparse` and `sprintf-js` present with `direct=False`.
  - `test_v1_nested_dev`: v1 lockfile with a nested duplicate (`a/node_modules/b`) and a `dev: true` entry; both versions of `b` returned; dev flag kept.
  - `test_scoped_name`: `node_modules/@scope/pkg/node_modules/@other/x` yields name `@other/x`.
  - `test_skips_link_and_file`: entries with `link: true` or `resolved` starting `file:` / `git+` are omitted.
  - `test_alias_uses_real_name`: entry `node_modules/foo` with `"name": "bar"` yields `name="bar"`.
  - `test_missing_lockfile_raises`.
- [ ] **Step 2:** Run, expect FAIL. Implement: v2/v3 read `packages`; name = text after the last `node_modules/`; `direct` when the key is exactly `node_modules/<name>` and the root entry `""` lists it in `dependencies`, `devDependencies` or `optionalDependencies`. v1 walks `dependencies` recursively. Run, expect PASS.
- [ ] **Step 3:** Commit `feat: parse package-lock v1-v3`.

### Task 3: Versions and OSV ranges

**Files:** Create `src/argon_crs/semver.py`, `tests/test_semver.py`.

**Interfaces:**
- Produces: `Version.parse(s: str) -> Version` (orderable; prerelease sorts below release per semver 2.0); `Version.is_prerelease: bool`; `is_affected(version: str, adv: Advisory) -> bool`; `semver_distance(a: str, b: str) -> Literal["none","patch","minor","major"]` (for `0.x`, a minor change counts as `major`, matching npm caret rules).

- [ ] **Step 1: Tests**
  - `test_prerelease_below_release`: `1.0.0-rc.1 < 1.0.0`.
  - `test_is_affected_js_yaml`: with ranges `[{introduced:"0"},{fixed:"3.14.2"}]` and `[{introduced:"4.0.0"},{fixed:"4.1.1"}]`: `3.13.0` True, `3.14.2` False, `4.0.0` True, `4.1.1` False, `5.0.0` False.
  - `test_last_affected`: `[{introduced:"1.0.0"},{last_affected:"1.2.0"}]`: `1.2.0` True, `1.2.1` False.
  - `test_explicit_versions_list`: advisory with `versions=("2.0.0",)` and no ranges: `2.0.0` True.
  - `test_distance`: `("3.13.0","3.15.2")=="minor"`, `("3.13.0","4.3.2")=="major"`, `("0.4.23","0.5.0")=="major"`, `("4.17.15","4.17.21")=="patch"`.
- [ ] **Step 2:** FAIL, implement per the OSV range evaluation algorithm (sort events by version, `"0"` lowest, walk), PASS.
- [ ] **Step 3:** Commit `feat: semver and OSV range evaluation`.

### Task 4: OSV client with snapshot mode

**Files:** Create `src/argon_crs/advisories.py`, `tests/test_advisories.py`, `tests/fixtures/osv/` (recorded once from the live API on the day of implementation, for `js-yaml@3.13.0` and `lodash@4.17.15`).

**Interfaces:**
- Produces:
  - `class AdvisorySource(Protocol): def advisories_for(self, deps: list[Dependency]) -> dict[tuple[str, str], list[Advisory]]`
  - `OsvClient(transport: Transport, cache_dir: Path | None = None)` implements it: `POST https://api.osv.dev/v1/querybatch` in chunks of 1000, follows `next_page_token`, then `GET https://api.osv.dev/v1/vulns/{id}` once per unique ID. `Advisory.ranges` keeps only `affected` entries whose `package.name` and ecosystem `npm` match.
  - `SnapshotSource(path: Path)` reads `{"created": "...", "advisories": {id: raw_osv_json}, "queries": {"name@version": [ids]}}`; unknown `name@version` raises `SnapshotMiss`.
  - `write_snapshot(path: Path, deps: list[Dependency], client: OsvClient) -> None`.
- [ ] **Step 1: Tests**
  - `test_querybatch_maps_ids`: with `FakeTransport` routes from fixtures, `js-yaml@3.13.0` maps to a list containing `GHSA-8j8c-7jfh-h6hx`; its severity is `"HIGH"`; aliases empty; `lodash@4.17.15` list contains `GHSA-p6mc-m468-83gw`.
  - `test_pagination_followed`: fake first response has `next_page_token`; second page's IDs are included.
  - `test_snapshot_roundtrip`: `write_snapshot` then `SnapshotSource` returns equal results.
  - `test_snapshot_miss_raises`.
- [ ] **Step 2:** FAIL, implement, PASS. Severity: `database_specific.severity` if present, else `"UNKNOWN"` (no CVSS math in v1; say so in a docstring).
- [ ] **Step 3:** Commit `feat: OSV advisory client and snapshots`.

### Task 5: Registry client, fix selection, KEV, `argon scan`

**Files:** Create `src/argon_crs/registry.py`, `src/argon_crs/fixes.py`, `src/argon_crs/kev.py`, `src/argon_crs/scanner.py`, `src/argon_crs/cli.py`, tests `tests/test_registry.py`, `tests/test_fixes.py`, `tests/test_kev.py`, `tests/test_scanner.py`, fixtures `tests/fixtures/npm/{js-yaml,lodash}.json` (trimmed packuments: `versions[*]` keeping only `version`, `deprecated`, `type`, `exports`, `main`, `engines`; plus `dist-tags`), `tests/fixtures/kev.json` (trimmed).
- Modify: `pyproject.toml` add `[project.scripts] argon = "argon_crs.cli:main"`.

**Interfaces:**
- Produces:
  - `RegistryClient(transport, cache_dir=None).package_info(name) -> PackageInfo` (`GET https://registry.npmjs.org/<name>`, scoped names URL-encoded as `@scope%2fname`); `SnapshotRegistry(path)` with the same method. `esm_only` = manifest `type == "module"` and no `"require"` key anywhere in `exports`.
  - `fixing_versions(info: PackageInfo, advs: list[Advisory]) -> list[str]`: published, not prerelease, not deprecated, not affected by any advisory; ascending.
  - `lowest_fix(current: str, info, advs, same_major: bool) -> str | None`; "same major" uses `semver_distance(current, v) != "major"`.
  - `load_kev(transport_or_path) -> frozenset[str]` from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (`vulnerabilities[*].cveID`).
  - `scan(repo: Path, advisories: AdvisorySource, registry, kev: frozenset[str]) -> ScanResult`; `ScanResult(repo: str, findings: list[Finding], transitive: list[Finding])`; `Finding(dep: Dependency, advisories: list[Advisory], info: PackageInfo | None, kev_ids: list[str], fix_same_major: str | None, fix_any: str | None, latest_is_fix: bool)`. Registry lookups only for direct findings.
  - CLI: `argon scan PATH [--snapshot-dir DIR] [--json]`. Human output: one line per finding with IDs and fixes; footer counts direct and transitive.
- [ ] **Step 1: Tests**
  - `test_esm_only_detection`: manifest `{"type":"module","exports":{"import":"./a.js"}}` True; with `{"require":"./a.cjs"}` False.
  - `test_lowest_fix_js_yaml`: from the recorded fixtures, `lowest_fix("3.13.0", same_major=True)` equals the value computed on the recording day (on 2026-12-09 this was `3.15.2`); `same_major=False` returns the same value; a fixture where only `4.x` fixes exist returns `None` for `same_major=True`.
  - `test_skips_prerelease_and_deprecated`: fixture with `3.16.0-beta.1` and deprecated `3.15.2` makes the lowest same-major fix the next clean version.
  - `test_latest_not_fix`: fixture where `latest` is affected gives `latest_is_fix=False`.
  - `test_kev_matches_alias`: advisory with alias `CVE-2021-44228` and a KEV set containing it yields `kev_ids == ["CVE-2021-44228"]`.
  - `test_scan_acme_snapshot`: scanning a copy of `acme-checkout-service` with snapshot sources returns two direct findings, `js-yaml` and `lodash`, and no string `CVE-2019-10766` anywhere in `json.dumps(result)`.
  - `test_cli_scan_json` via `main(["scan", path, "--snapshot-dir", ..., "--json"])` exits 0 and prints valid JSON.
- [ ] **Step 2:** FAIL, implement, PASS.
- [ ] **Step 3:** Record a live smoke run: `argon scan acme-checkout-service` (network, free). Paste nothing secret; just confirm it prints findings.
- [ ] **Step 4:** Commit `feat: registry, fix selection, KEV flag, argon scan`.

**Milestone 1 update to user.**

## Milestone 2: Reachability

### Task 6: Node reachability helper

**Files:** Create `tools/reach/package.json` (`"type":"module"`, `"private":true`, dependency `"@babel/parser": "8.1.6"`, script `"test": "node --test"`), `tools/reach/package-lock.json` (from `npm install --ignore-scripts`), `tools/reach/reach.mjs`, `tools/reach/test/reach.test.mjs`, fixtures `tools/reach/test/fixtures/<case>/`.

**Interfaces:**
- Produces: `node tools/reach/reach.mjs <repoRoot>` reads stdin JSON `{"packages": ["js-yaml", ...]}` and writes stdout JSON:
  ```json
  {"files_parsed": 3, "parse_errors": [{"file": "src/x.js", "message": "..."}],
   "packages": {"js-yaml": {"imports": [{"file": "checkout.js", "line": 1, "kind": "require", "specifier": "js-yaml", "local": "yaml"}],
                             "calls":   [{"file": "checkout.js", "line": 5, "member": "load"}]}}}
  ```
  `kind` in `require | import | dynamic_import`. Paths relative to root, `/` separators. Files: `.js .cjs .mjs .jsx .ts .tsx`, skipping `node_modules`, `.git`, `dist`, `build`, `coverage`. A subpath specifier `lodash/template` belongs to package `lodash`; calls through its binding have `member` `"template"`. A call to a whole-module binding (`const f = require('x'); f()`) has `member` `"default"`.
- Parser options: `sourceType: "unambiguous"`, `errorRecovery: true`, `allowReturnOutsideFunction: true`, `allowImportExportEverywhere: true`; plugins `["jsx"]` for JS files, `["typescript"]` for `.ts`, `["typescript","jsx"]` for `.tsx`. Bindings are tracked per file without scope analysis (stated limitation).
- [ ] **Step 1: Tests (node --test)**, one fixture per case, asserting exact `member` and `line`:
  `cjs_member_call` (`yaml.load`), `cjs_destructure_rename` (`const { load: parse } = require('js-yaml'); parse(x)` gives member `load`), `esm_named_alias`, `esm_namespace`, `esm_default_call`, `dynamic_import` (import recorded, `kind` `dynamic_import`), `subpath_require` (`lodash/template`), `declared_not_imported` (empty imports), `node_modules_skipped`, `parse_error_reported` (one bad file listed in `parse_errors`, other files still analysed), `typescript_file`.
- [ ] **Step 2:** `cd tools/reach && npm install --ignore-scripts && npm test`: FAIL, implement, PASS.
- [ ] **Step 3:** Commit `feat: babel-based reachability helper`.

### Task 7: Reachability in Python

**Files:** Create `src/argon_crs/reachability.py`, `data/vulnerable_symbols.json` (starts with `GHSA-8j8c-7jfh-h6hx` → `js-yaml`, `["load"]`, source link to the advisory; `GHSA-p6mc-m468-83gw` → `lodash`, `["zipObjectDeep"]`, source link), `tests/test_reachability.py`.

**Interfaces:**
- Consumes: Task 6 JSON.
- Produces:
  - `Reachability(level: Literal["not_imported","imported","vulnerable_call"], has_symbol_data: bool, complete: bool, imports: list[dict], calls: list[dict], vulnerable_calls: list[dict])`. `complete` is False when any file had a parse error.
  - `load_symbols(path: Path) -> dict[str, dict]`.
  - `analyze(repo: Path, findings: list[Finding], symbols: dict) -> dict[str, Reachability]`: one Node call per repo, timeout 120 s; raises `ReachabilityError` if `node` or `tools/reach/node_modules` is missing. `vulnerable_call` only when `has_symbol_data` and a call's `member` is in the union of symbol lists for that package's advisories.
- [ ] **Step 1: Tests (marked `node`)**: acme copy gives `js-yaml` level `vulnerable_call` with evidence `checkout.js` line 5, and `lodash` level `not_imported`; a repo importing `lodash` but calling only `get` gives `imported` with `has_symbol_data=True`; a package with no symbol entry that is called gives `imported`, `has_symbol_data=False`; a repo with one unparsable file gives `complete=False`.
- [ ] **Step 2:** FAIL, implement, PASS. Add `argon scan --reach` that prints level and evidence.
- [ ] **Step 3:** Commit `feat: reachability levels with evidence`.

**Milestone 2 update to user.**

## Milestone 3: Actions, sandbox, end to end

### Task 8: Candidate actions

**Files:** Create `src/argon_crs/actions.py`, `tests/test_actions.py`.

**Interfaces:**
- Produces:
  - `ACTIONS = ("bump_min_same_major", "bump_min_fix", "bump_latest", "remove_unused", "suppress")`
  - `Candidate(action: str, package: str, from_version: str, to_version: str | None, distance: str, merged: tuple[str, ...] = ())`
  - `candidates(f: Finding, r: Reachability) -> list[Candidate]`, in `ACTIONS` order, masking per design section 3; a later bump with the same `to_version` as an earlier one is dropped and its name added to the earlier one's `merged`. `remove_unused` needs `r.level == "not_imported" and r.complete`. `suppress` needs `r.complete` and either `not_imported`, or `imported` with `has_symbol_data`. Dev dependencies follow the same rules.
  - `apply(c: Candidate, workdir: Path) -> None`: edits `package.json` in the section that declares the package, exact version string, keeps detected indent and trailing newline; `remove_unused` deletes the key; `suppress` changes nothing.
- [ ] **Step 1: Tests**: masking table cases (one test per row of the design table, plus `complete=False` masking both `remove_unused` and `suppress`); merge when `bump_min_fix == bump_min_same_major`; `apply` keeps 2-space indent and a devDependency stays in `devDependencies`.
- [ ] **Step 2:** FAIL, implement, PASS. Commit `feat: candidate remediation actions`.

### Task 9: Docker sandbox

**Files:** Create `sandbox/Dockerfile` (`FROM node:22-slim@sha256:<digest resolved at build time and written into the file>`, `RUN mkdir /workspace`, no extra packages), `src/argon_crs/sandbox.py`, `tests/test_sandbox.py`.

**Interfaces:**
- Produces:
  - `SandboxConfig(image: str = "argon-sandbox:1", cpus: float = 1.0, memory: str = "1g", pids_limit: int = 256, install_timeout: int = 300, test_timeout: int = 300)`
  - `RunResult(install_ok: bool, tests_ok: bool, install_exit: int, test_exit: int, timed_out: bool, duration_s: float, install_log_tail: str, test_log_tail: str, lock_changed: int, status: str)`; `status` in `ok | install_failed | tests_failed | timed_out | cannot_verify`.
  - `DockerSandbox(config, run=subprocess.run)` with `install_command(workdir) -> list[str]`, `test_command(workdir) -> list[str]`, `verify(repo: Path, c: Candidate | None) -> tuple[RunResult, Path]` (copies repo to a temp dir ignoring `.git` and `node_modules`, applies `c` if given, runs install then test; returns the result and the patched copy, which the caller deletes).
  - `lock_changed(before: list[Dependency], after: list[Dependency]) -> int` (count of names whose version set differs).
  - `has_usable_test_script(repo: Path) -> bool` (False when missing or npm's default placeholder).
- Both commands: `--rm --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --read-only --tmpfs /tmp:rw,nosuid,size=256m --cpus --memory --pids-limit -e HOME=/tmp -e npm_config_cache=/tmp/.npm --mount type=bind,src=<copy>,dst=/workspace --workdir /workspace`.
  - Install adds nothing for network and runs `sh -c "npm install --package-lock-only --ignore-scripts --no-audit --no-fund && npm ci --ignore-scripts --no-audit --no-fund"`.
  - Test adds `--network none` and runs `npm test`.
- [ ] **Step 1: Tests**: `test_install_has_ignore_scripts_and_network`; `test_test_command_has_network_none_and_readonly`; `test_verify_timeout_maps_to_timed_out` (fake `run` raising `TimeoutExpired`); `test_cannot_verify_without_test_script` (no Docker call made); `test_lock_changed_counts`; `@docker test_acme_baseline_passes` (no candidate, acme tests pass).
- [ ] **Step 2:** FAIL, implement, PASS (unit tests); docker test runs once Docker is available.
- [ ] **Step 3:** Commit `feat: two-phase docker sandbox`.

### Task 10: Pipeline, rule policy, report, `argon fix`

**Files:** Create `src/argon_crs/policy/__init__.py`, `src/argon_crs/policy/base.py`, `src/argon_crs/policy/baselines.py`, `src/argon_crs/pipeline.py`, `src/argon_crs/report.py`, tests `tests/test_baselines.py`, `tests/test_pipeline.py`, `tests/test_report.py`. Modify `cli.py`.

**Interfaces:**
- Produces:
  - `class Policy(Protocol): name: str; def rank(self, ctx: DecisionContext, valid: list[str]) -> list[str]; def update(self, ctx: DecisionContext, action: str, reward: float) -> None`
  - `DecisionContext(finding: Finding, reach: Reachability, candidates: list[Candidate])` (in `policy/base.py`).
  - Baselines in `baselines.py`: `RandomPolicy(seed)`, `AlwaysPolicy(action)` (ranks that action first, rest in `ACTIONS` order), `RulePolicy()` (`remove_unused`, then `suppress` if valid; else `bump_min_same_major`, else `bump_min_fix`, else `bump_latest`).
  - `run_fix(repo: Path, scan: ScanResult, reach: dict[str, Reachability], policy: Policy, sandbox, budget: int = 3) -> FixResult`: per finding, try candidates in policy order up to `budget` sandbox runs (`suppress` costs no run), keep the first `ok`; then apply all kept bumps/removals together on one copy and verify once more; write `combined_ok`.
  - `FixResult(decisions: list[DecisionRecord], combined: RunResult | None, combined_ok: bool, patch_dir: Path | None)`; `DecisionRecord(package, tried: list[tuple[Candidate, RunResult | None]], chosen: Candidate | None, policy_order: list[str], scores: dict[str, float] | None)`.
  - `render_markdown(scan, reach, fix) -> str`, `to_json(scan, reach, fix) -> dict`. Every advisory line links its `url`; every reachability claim lists file:line.
  - CLI: `argon fix PATH --out DIR [--budget N] [--policy rule|random|always:<action>|linucb:<model.json>] [--snapshot-dir DIR]` writes `DIR/report.md`, `DIR/result.json`, `DIR/package.json`, `DIR/package-lock.json` (only if `combined_ok`).
- [ ] **Step 1: Tests** with a fake sandbox: budget stops after N runs; first `ok` kept; `cannot_verify` repo keeps nothing; `combined_ok=False` when the combined run fails; report contains `https://osv.dev/vulnerability/GHSA-8j8c-7jfh-h6hx` and `checkout.js:5` for acme and never `CVE-2019-10766`; `RulePolicy` order matches the rule for three hand-built contexts.
- [ ] **Step 2:** FAIL, implement, PASS.
- [ ] **Step 3 (`docker`):** `argon fix acme-checkout-service --out results/acme` runs end to end. Expected: `js-yaml` fixed by `bump_min_same_major`, `lodash` resolved by `remove_unused` (it is never imported), combined run `ok`.
- [ ] **Step 4:** Commit `feat: argon fix pipeline with rule policy and report`.

**Milestone 3 update to user.**

## Milestone 4: Corpus

### Task 11: Scenarios and generator

**Files:** Create `corpus/scenarios/*.toml` (about 25), `src/argon_crs/corpus/generate.py`, `src/argon_crs/corpus/__init__.py`, `tests/test_generate.py`. Output: `corpus/repos/<repo_id>/` (`package.json`, `package-lock.json`, `src/*.js|mjs`, `test/*.test.js|mjs`), `corpus/truth.jsonl`, `corpus/splits.json`. Extend `data/vulnerable_symbols.json` for every advisory a scenario targets.

**Scenario format (TOML):**
```toml
id = "js-yaml-3"
package = "js-yaml"
version = "3.13.0"
vulnerable_fns = ["load"]          # must match data/vulnerable_symbols.json
[uses.vulnerable]                   # calls a vulnerable function
body = "return {call:load}(input);"
test = "assert.deepStrictEqual(run('a: 1'), { a: 1 });"
[uses.safe]                         # imports, calls only safe functions
body = "return {call:dump}(input);"
test = "assert.strictEqual(run({ a: 1 }), 'a: 1\\n');"
[uses.legacy]                       # optional: uses an API a later major removed
body = "return {call:safeLoad}(input);"
test = "assert.deepStrictEqual(run('a: 1'), { a: 1 });"
```
`{call:name}` renders per style: `ns.name` (CJS/ESM namespace), `name` (named import / destructure), `alias_name` (renamed import).

**Candidate packages** (verify each against the live OSV/npm data while writing; drop any with install scripts or native addons; keep ones with both a same-major fix and a later breaking major where possible): js-yaml 3.13.0, lodash 4.17.15, minimist 1.2.5, marked 2.0.0, handlebars 4.5.2, underscore 1.12.0, qs 6.5.2, ws 7.4.5, semver 5.7.1, json5 2.2.1, node-fetch 2.6.0, axios 0.21.0, jsonwebtoken 8.5.1, moment 2.29.1, ejs 3.1.6, minimatch 3.0.4, glob-parent 5.1.1, ansi-regex 5.0.0, nanoid 3.1.20, validator 13.6.0, shell-quote 1.7.2, ini 1.3.5, xml2js 0.4.23, dot-prop 4.2.0, path-to-regexp 0.1.7, tough-cookie 2.5.0, follow-redirects 1.14.0, word-wrap 1.2.3.

**Interfaces:**
- Produces: `generate(scenarios_dir: Path, out_dir: Path, n_repos: int = 150, seed: int = 2026) -> None`. Each repo: 1-3 scenarios; per scenario a reachability variant in `{vulnerable, safe, legacy, declared_only}` and a style in `{cjs_namespace, cjs_destructure, esm_namespace, esm_named, esm_alias}`; ESM styles use `.mjs`; `npm test` = `node --test test/`. Lockfiles made with host `npm install --package-lock-only --ignore-scripts` (network, no code runs).
- `truth.jsonl` rows: `{"repo": id, "package": name, "imported": bool, "called": [fns], "reachable": bool}` with `reachable = bool(set(called) & set(vulnerable_fns))`. Kept outside repo folders.
- `splits.json`: `{"seed": 2026, "heldout_packages": [...], "train": [...], "heldout_repo": [...], "heldout_package": [...]}`. About one third of scenario packages go to `heldout_packages`; every repo containing one goes to `heldout_package`; remaining repos split 70/30 into `train` / `heldout_repo`.
- [ ] **Step 1: Tests**: determinism (same seed, identical tree hash); every `{call:...}` resolved; no repo in more than one split; no `heldout_packages` package in any `train` repo; truth row per (repo, package).
- [ ] **Step 2:** FAIL, implement, PASS. Generate corpus. Also add an `argon eval-reach` check: run `analyze` on every repo and report precision/recall of `imported` and `vulnerable_call` against `truth.jsonl` (written to `docs/evaluation.md` later).
- [ ] **Step 3:** Snapshot OSV and npm data for all corpus packages into `data/osv-snapshot-<date>.json` and `data/npm-snapshot-<date>.json`. Commit `feat: synthetic corpus generator and snapshots`.

### Task 12: Outcome table

**Files:** Create `src/argon_crs/corpus/outcomes.py`, `tests/test_outcomes.py`, output `corpus/outcomes.jsonl`.

**Interfaces:**
- Produces: `collect_outcomes(corpus_dir: Path, sandbox, out: Path, workers: int = 4) -> None`, resumable (skips `(repo, package, action)` keys already in `out`). First runs each repo's baseline (no change); repos whose baseline fails are listed in `corpus/excluded.json` with the log tail and skipped. Rows: `{"repo","package","action","to_version","distance","status","install_ok","tests_ok","vuln_removed","lock_changed","duration_s"}`. `vuln_removed` = the new lockfile's version of the package is not affected by any of its advisories in the snapshot (`remove_unused`: package absent).
- [ ] **Step 1: Tests** with a fake sandbox: resume skips done keys; failed-baseline repo excluded; `suppress` rows written without a sandbox run.
- [ ] **Step 2:** FAIL, implement, PASS.
- [ ] **Step 3 (`docker`, long):** run in the background; about 5 hours. Commit `corpus/outcomes.jsonl` and `corpus/excluded.json` with `feat: measured outcome table`.

**Milestone 4 update to user** (include counts: repos, decisions, how many upgrades broke tests).

## Milestone 5: Learner and evaluation

### Task 13: Features, reward, environment

**Files:** Create `src/argon_crs/features.py`, `src/argon_crs/env.py`, `tests/test_features.py`, `tests/test_env.py`.

**Interfaces:**
- Produces:
  - `FEATURE_NAMES` (15, in this order): `bias, severity, log_n_adv, reach_not_imported, reach_imported, reach_vuln_call, has_symbol_data, log_call_sites, log_members, is_dev, dist_patch, dist_minor, dist_major, target_esm_only, target_engines_mismatch`. `severity = SEVERITY_RANK/4`; logs are `log1p`; `dist_*` one-hot of the action's own distance (all zero for `remove_unused`, `suppress`); `target_engines_mismatch` when the target's `engines.node` excludes Node 22.
  - `features(ctx: DecisionContext, action: str) -> np.ndarray` (shape `(15,)`, float64).
  - `RewardConfig(fail=-1.0, fixed=1.0, minor=0.1, major=0.3, per_lock_change=0.01, lock_cap=20, remove=1.0, suppress_ok=0.3, suppress_bad=-1.0, not_removed=-0.5)`.
  - `reward(row: dict, truth: dict, cfg) -> float`: status not `ok` gives `fail`; `suppress` gives `suppress_ok` if `not truth["reachable"]` else `suppress_bad`; `remove_unused` ok gives `remove`; bump ok with `vuln_removed` gives `fixed - distance penalty - per_lock_change*min(lock_changed, lock_cap)`; bump ok without `vuln_removed` gives `not_removed`.
  - `RemediationEnv(corpus_dir: Path, snapshot_dir: Path, cfg: RewardConfig)`: `.decisions(split: str) -> list[DecisionContext]` (built by running `scan` and `analyze` on each repo with snapshot sources; cached to `results/tmp/contexts.pkl`), `.valid(ctx) -> list[str]`, `.reward(ctx, action) -> float`, `.oracle(ctx) -> str`.
- [ ] **Step 1: Tests**: one test per reward branch with exact values (e.g. ok minor bump, `vuln_removed`, `lock_changed=3` gives `1 - 0.1 - 0.03 = 0.87`); feature vector length 15 and one-hot sums; env on a two-repo mini corpus fixture returns the expected valid sets and oracle.
- [ ] **Step 2:** FAIL, implement, PASS. Commit `feat: features, reward, remediation env`.

### Task 14: LinUCB

**Files:** Create `src/argon_crs/policy/linucb.py`, `tests/test_linucb.py`.

**Interfaces:**
- Produces: `LinUCB(actions=ACTIONS, dim=15, alpha=1.0, ridge=1.0)` implementing `Policy`; disjoint per-action `A = ridge*I`, `b = 0`; score = `theta·x + alpha*sqrt(x·A⁻¹·x)` with `x = features(ctx, action)`; `rank` sorts valid actions by score (ties by `ACTIONS` order); `greedy()` returns a copy with `alpha=0`; `scores(ctx, valid) -> dict[str, float]`; `save(path)` / `load(path)` as JSON (`A`, `b` as lists, plus `FEATURE_NAMES` for a mismatch check).
- [ ] **Step 1: Tests**: on a synthetic two-action problem where action B pays 1 when feature 1 is high and A pays 1 otherwise, after 500 updates greedy accuracy > 0.9; untried action gets the exploration bonus; save/load roundtrip gives identical scores; loading a model with different `FEATURE_NAMES` raises.
- [ ] **Step 2:** FAIL, implement, PASS. Commit `feat: LinUCB remediation policy`.

### Task 15: Evaluation and report

**Files:** Create `src/argon_crs/evaluate.py`, `tests/test_evaluate.py`, outputs `results/eval.json`, `docs/evaluation.md`. Modify `cli.py` (`argon train`, `argon eval`).

**Interfaces:**
- Produces:
  - `train_linucb(env, alpha: float, seed: int, epochs: int = 5) -> LinUCB`: shuffle train decisions per epoch with `seed`; for each, `a = rank(...)[0]`, `update(ctx, a, env.reward(ctx, a))` (bandit feedback only).
  - `select_alpha(env, grid=(0.1, 0.3, 1.0, 3.0), folds=5, seed=2026) -> float`: k-fold on train repos, by mean greedy reward.
  - `evaluate(env, split: str, seeds: int = 20) -> dict`: policies `random`, `always:bump_min_fix`, `always:bump_latest`, `rule`, `linucb`, `oracle`. Per policy and split (`heldout_repo`, `heldout_package`): mean reward, fix rate at first try (first action `ok` and `vuln_removed`, or a correct `remove_unused`), test-break rate, unsafe-suppress rate, mean runs to first passing fix with budget 3. Seeded policies averaged over 20 seeds per decision; 95% percentile bootstrap over decisions, 2000 resamples, seed 2026.
  - `render_evaluation_md(results: dict) -> str`: tables per split, plus corpus counts, excluded repos, reachability precision/recall, reward weights, a reward-weight sensitivity row (`major` penalty 0.1 and 0.5), and a plain sentence stating whether `linucb` beats `rule` on each split (non-overlapping CIs means "beats"; overlapping means "no clear difference").
- [ ] **Step 1: Tests** on the mini corpus fixture: `oracle` mean reward ≥ every other policy; `always:bump_latest` fix rate equals the hand-computed value; bootstrap CI contains the mean; the verdict sentence says "no clear difference" when CIs overlap.
- [ ] **Step 2:** FAIL, implement, PASS.
- [ ] **Step 3:** Run `argon eval` on the real corpus; write `docs/evaluation.md`; save `results/linucb.json`. Commit `feat: held-out evaluation against baselines`.

**Milestone 5 update to user** with the numbers, before the README changes.

## Milestone 6: PR drafting, README, clean-up

### Task 16: PR body and guarded `--open-pr`

**Files:** Create `src/argon_crs/pr.py`, `tests/test_pr.py`. Modify `cli.py`.

**Interfaces:**
- Produces: `render_pr_body(scan, reach, fix) -> str` (template, no LLM): advisories with OSV links and KEV flag, reachability evidence file:line, per decision the policy order and scores and each tried action's status, combined test log tail, lockfile change count, and a line "Generated by argon-crs. Decisions were made by code, not by a language model."; `open_pr(repo: Path, fix: FixResult, *, confirm: bool, run=subprocess.run) -> str` raises `PermissionError` unless `confirm` is True and `fix.combined_ok`; creates branch `argon/fix-<short hash>`, commits `package.json` and lockfile, runs `gh pr create`. CLI flag `--open-pr` additionally requires typing the repo name at a prompt.
- Optional LLM explainer is **not** built here; the user picks a provider first (cost).
- [ ] **Step 1: Tests**: refuses without `confirm`; refuses when `combined_ok` False; body contains OSV links and no `CVE-2019-10766`; fake `run` receives `gh pr create` only on the allowed path.
- [ ] **Step 2:** FAIL, implement, PASS. Commit `feat: evidence-backed PR body and guarded PR opening`.

### Task 17: Clean-up and README (depends on the user's answer to open question 2)

**Files:** Remove (if approved): `crs-agent-backend/` tracked files, root `Dockerfile`, `.dockerignore`. Modify `README.md`, `docs/design.md` (mark open questions resolved). Create `.github/workflows/ci.yml` (pytest + `node --test`; no Docker job) only if the user wants CI.

- [ ] **Step 1:** Create local tag `hackathon-2026-10` at `58c57db` (not pushed).
- [ ] **Step 2:** Remove approved files; `grep -rn "CVE-2019-10766\|50%\|alert fatigue\|Q-table" --exclude-dir=.git .` returns only historical notes in `docs/design.md`.
- [ ] **Step 3:** Rewrite README: what it does, how to run (`argon scan`, `argon fix`), sandbox flags, limitations (synthetic corpus, import-level reachability, direct deps only, install scripts skipped), evaluation numbers copied from `docs/evaluation.md` with the verdict sentence verbatim.
- [ ] **Step 4:** Full test run passes (`.venv/Scripts/python -m pytest` and `npm test` in `tools/reach`). Commit `docs: honest README for the rebuilt agent`.
- [ ] **Step 5:** Write the plan for repo rename, deleting the 18 `crs/*` remote branches and closing PR #3 as a list for the user; do none of it.
