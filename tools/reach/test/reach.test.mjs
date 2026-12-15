import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REACH = join(dirname(fileURLToPath(import.meta.url)), "..", "reach.mjs");

// Build a throwaway repo from {relativePath: source} and run reach.mjs on it.
function run(files, packages) {
  const root = mkdtempSync(join(tmpdir(), "reach-"));
  for (const [rel, source] of Object.entries(files)) {
    const full = join(root, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, source);
  }
  const proc = spawnSync(process.execPath, [REACH, root], { input: JSON.stringify({ packages }), encoding: "utf8" });
  assert.equal(proc.status, 0, proc.stderr);
  return JSON.parse(proc.stdout);
}

const calls = (out, pkg) => out.packages[pkg].calls.map((c) => [c.file, c.line, c.member, c.kind]);

test("cjs_member_call", () => {
  const out = run({ "checkout.js": "const yaml = require('js-yaml');\n\nfunction f(s) {\n  return yaml.load(s);\n}\n" }, ["js-yaml"]);
  assert.deepEqual(out.packages["js-yaml"].imports, [
    { file: "checkout.js", line: 1, kind: "require", specifier: "js-yaml", local: "yaml" },
  ]);
  assert.deepEqual(calls(out, "js-yaml"), [["checkout.js", 4, "load", "call"]]);
  assert.equal(out.files_parsed, 1);
});

test("cjs_destructure_rename", () => {
  const out = run({ "a.js": "const { load: parse, dump } = require('js-yaml');\nparse(x);\ndump(y);\n" }, ["js-yaml"]);
  assert.deepEqual(calls(out, "js-yaml"), [
    ["a.js", 2, "load", "call"],
    ["a.js", 3, "dump", "call"],
  ]);
});

test("require_chain_call", () => {
  const out = run({ "a.js": "module.exports = (s) => require('js-yaml').load(s);\n" }, ["js-yaml"]);
  assert.equal(out.packages["js-yaml"].imports.length, 1);
  assert.deepEqual(calls(out, "js-yaml"), [["a.js", 1, "load", "call"]]);
});

test("esm_named_alias", () => {
  const out = run({ "a.mjs": "import { zipObjectDeep as zod, get } from 'lodash';\nzod(a, b);\n" }, ["lodash"]);
  assert.deepEqual(out.packages.lodash.imports.map((i) => [i.kind, i.local]), [
    ["import", "zod"],
    ["import", "get"],
  ]);
  assert.deepEqual(calls(out, "lodash"), [["a.mjs", 2, "zipObjectDeep", "call"]]);
});

test("esm_namespace", () => {
  const out = run({ "a.mjs": "import * as yaml from 'js-yaml';\nexport const f = (s) => yaml.load(s);\n" }, ["js-yaml"]);
  assert.deepEqual(calls(out, "js-yaml"), [["a.mjs", 2, "load", "call"]]);
});

test("esm_default_call", () => {
  const out = run({ "a.mjs": "import minimist from 'minimist';\nconst argv = minimist(process.argv);\n" }, ["minimist"]);
  assert.deepEqual(calls(out, "minimist"), [["a.mjs", 2, "default", "call"]]);
});

test("cjs_whole_module_call", () => {
  const out = run({ "a.js": "const parse = require('minimist');\nparse([]);\n" }, ["minimist"]);
  assert.deepEqual(calls(out, "minimist"), [["a.js", 2, "default", "call"]]);
});

test("member_reference_without_call", () => {
  const out = run({ "a.js": "const yaml = require('js-yaml');\nconst docs = inputs.map(yaml.load);\n" }, ["js-yaml"]);
  assert.deepEqual(calls(out, "js-yaml"), [["a.js", 2, "load", "reference"]]);
});

test("dynamic_import", () => {
  const out = run({ "a.mjs": "const yaml = await import('js-yaml');\nyaml.load(s);\n" }, ["js-yaml"]);
  assert.deepEqual(out.packages["js-yaml"].imports.map((i) => i.kind), ["dynamic_import"]);
  assert.deepEqual(calls(out, "js-yaml"), [["a.mjs", 2, "load", "call"]]);
});

test("subpath_require", () => {
  const out = run({ "a.js": "const template = require('lodash/template');\ntemplate('<%= x %>');\n" }, ["lodash"]);
  assert.equal(out.packages.lodash.imports[0].specifier, "lodash/template");
  assert.deepEqual(calls(out, "lodash"), [["a.js", 2, "template", "call"]]);
});

test("scoped_package_subpath", () => {
  const out = run({ "a.js": "const { x } = require('@scope/pkg/sub');\nx();\n" }, ["@scope/pkg"]);
  assert.deepEqual(calls(out, "@scope/pkg"), [["a.js", 2, "x", "call"]]);
});

test("declared_not_imported", () => {
  const out = run({ "a.js": "const fs = require('fs');\nfs.readFileSync('x');\n" }, ["lodash"]);
  assert.deepEqual(out.packages.lodash, { imports: [], calls: [] });
});

test("re_export_counts_as_import", () => {
  const out = run({ "index.mjs": "export { load } from 'js-yaml';\n" }, ["js-yaml"]);
  assert.deepEqual(out.packages["js-yaml"].imports.map((i) => i.kind), ["import"]);
});

test("type_only_import_ignored", () => {
  const out = run({ "a.ts": "import type { Options } from 'js-yaml';\nlet o: Options;\n" }, ["js-yaml"]);
  assert.deepEqual(out.packages["js-yaml"].imports, []);
});

test("node_modules_and_coverage_skipped", () => {
  const out = run(
    {
      "node_modules/x/index.js": "require('js-yaml').load(s);\n",
      "coverage/lcov-report/x.js": "require('js-yaml').load(s);\n",
      "src/a.js": "module.exports = 1;\n",
    },
    ["js-yaml"],
  );
  assert.deepEqual(out.packages["js-yaml"].imports, []);
  assert.equal(out.files_parsed, 1);
});

test("parse_error_reported", () => {
  const out = run(
    {
      "bad.js": "const = = ;\n",
      "good.js": "const yaml = require('js-yaml');\nyaml.load(s);\n",
    },
    ["js-yaml"],
  );
  assert.equal(out.parse_errors.length, 1);
  assert.equal(out.parse_errors[0].file, "bad.js");
  assert.deepEqual(calls(out, "js-yaml"), [["good.js", 2, "load", "call"]]);
});

test("typescript_file", () => {
  const out = run(
    { "src/a.ts": "import { load } from 'js-yaml';\nexport function f(s: string): unknown {\n  return load(s);\n}\n" },
    ["js-yaml"],
  );
  assert.deepEqual(calls(out, "js-yaml"), [["src/a.ts", 3, "load", "call"]]);
});

test("tsx_file", () => {
  const out = run(
    { "a.tsx": "import * as _ from 'lodash';\nexport const C = (p: any) => <div>{_.template(p.t)()}</div>;\n" },
    ["lodash"],
  );
  assert.deepEqual(calls(out, "lodash"), [["a.tsx", 2, "template", "call"]]);
});

// Review fixes: record the method actually called, treat `default` as the whole module.
const callsVia = (out, pkg) => out.packages[pkg].calls.map((c) => [c.member, c.via ?? null]);

test("method_on_named_binding_records_method", () => {
  const out = run({ "a.js": "const { marked } = require('marked');\nmarked.parse(s);\n" }, ["marked"]);
  assert.deepEqual(callsVia(out, "marked"), [["parse", "marked"]]);
});

test("destructured_default_is_whole_module", () => {
  const out = run({ "a.mjs": "const { default: yaml } = await import('js-yaml');\nyaml.load(s);\n" }, ["js-yaml"]);
  assert.deepEqual(callsVia(out, "js-yaml"), [["load", null]]);
});

test("member_default_is_whole_module", () => {
  const out = run({ "a.js": "const yaml = require('js-yaml').default;\nyaml.load(s);\n" }, ["js-yaml"]);
  assert.deepEqual(callsVia(out, "js-yaml"), [["load", null]]);
});

test("computed_member_is_marked", () => {
  const out = run({ "a.js": "const _ = require('lodash');\n_[name](o);\n" }, ["lodash"]);
  assert.deepEqual(callsVia(out, "lodash"), [["<computed>", null]]);
});

test("ts_import_equals_require", () => {
  const out = run({ "a.ts": "import yaml = require('js-yaml');\nyaml.load(s);\n" }, ["js-yaml"]);
  assert.deepEqual(out.packages["js-yaml"].imports.map((i) => i.kind), ["require"]);
  assert.deepEqual(callsVia(out, "js-yaml"), [["load", null]]);
});

test("build_and_dist_folders_are_scanned", () => {
  const out = run({ "build/gen.js": "require('js-yaml').load(s);\n", "dist/x.js": "require('lodash');\n" }, ["js-yaml", "lodash"]);
  assert.equal(out.packages["js-yaml"].imports.length, 1);
  assert.equal(out.packages.lodash.imports.length, 1);
});
