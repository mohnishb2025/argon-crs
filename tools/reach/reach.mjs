#!/usr/bin/env node
// Finds where npm packages are imported and which of their exports are called or referenced.
//
// Usage: node reach.mjs <repoRoot>   (stdin: {"packages": ["js-yaml", ...]})
// Output (stdout): {"files_parsed": n, "parse_errors": [...], "packages": {name: {imports, calls}}}
//
// Limits, by design: bindings are tracked per file without scope analysis; computed module
// names, re-exports through other local files, and calls made inside other packages are not
// followed. A computed member (`lib[name]()`) is recorded as "<computed>" so callers can treat
// the use as unresolved. A bare identifier passed as a value (`arr.map(load)`) is not counted; a member
// passed as a value (`arr.map(yaml.load)`) is counted as a "reference".

import { readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { parse } from "@babel/parser";

const SKIP_DIRS = new Set(["node_modules", ".git", "coverage"]);
const EXTENSIONS = new Set([".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx"]);
const SKIP_KEYS = new Set(["loc", "start", "end", "range", "extra", "leadingComments", "trailingComments", "innerComments"]);

export function packageOf(specifier) {
  if (!specifier || specifier.startsWith(".") || specifier.startsWith("/") || specifier.startsWith("node:")) return null;
  const parts = specifier.split("/");
  if (specifier.startsWith("@")) {
    if (parts.length < 2) return null;
    return { name: `${parts[0]}/${parts[1]}`, subpath: parts.slice(2).join("/") };
  }
  return { name: parts[0], subpath: parts.slice(1).join("/") };
}

function subpathMember(subpath) {
  if (!subpath) return null;
  const last = subpath.split("/").pop();
  return last.replace(/\.(c|m)?js$/, "") || null;
}

function listFiles(root) {
  const out = [];
  const visit = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) visit(full);
      } else if (entry.isFile() && EXTENSIONS.has(extname(entry.name))) {
        out.push(full);
      }
    }
  };
  visit(root);
  return out.sort();
}

function pluginsFor(file) {
  const ext = extname(file);
  if (ext === ".tsx") return ["typescript", "jsx"];
  if (ext === ".ts" || ext === ".cts" || ext === ".mts") return ["typescript"];
  return ["jsx"];
}

function walk(node, visit, parent = null) {
  if (!node || typeof node.type !== "string") return;
  visit(node, parent);
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const value = node[key];
    if (Array.isArray(value)) {
      for (const child of value) if (child && typeof child.type === "string") walk(child, visit, node);
    } else if (value && typeof value.type === "string") {
      walk(value, visit, node);
    }
  }
}

function stringValue(node) {
  if (!node) return null;
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0].value.cooked;
  return null;
}

function propertyName(member) {
  if (!member.computed && member.property.type === "Identifier") return member.property.name;
  return stringValue(member.property);
}

const isMember = (n) => n && (n.type === "MemberExpression" || n.type === "OptionalMemberExpression");
const isCall = (n) => n && (n.type === "CallExpression" || n.type === "OptionalCallExpression" || n.type === "NewExpression");

// If `expr` loads a module (require, import(), await import(), or a member of one), describe it.
function moduleRef(expr) {
  if (!expr) return null;
  if (expr.type === "AwaitExpression") return moduleRef(expr.argument);
  if (expr.type === "CallExpression" && expr.callee.type === "Identifier" && expr.callee.name === "require") {
    const spec = stringValue(expr.arguments[0]);
    return spec ? { spec, kind: "require", node: expr, member: null } : null;
  }
  if (expr.type === "ImportExpression") {
    const spec = stringValue(expr.source);
    return spec ? { spec, kind: "dynamic_import", node: expr, member: null } : null;
  }
  if (expr.type === "CallExpression" && expr.callee.type === "Import") {
    const spec = stringValue(expr.arguments[0]);
    return spec ? { spec, kind: "dynamic_import", node: expr, member: null } : null;
  }
  if (isMember(expr)) {
    const inner = moduleRef(expr.object);
    const name = propertyName(expr);
    if (inner && inner.member === null && name) return name === "default" ? inner : { ...inner, member: name };
  }
  return null;
}

export function analyzeSource(source, file, wanted) {
  const ast = parse(source, {
    sourceType: "unambiguous",
    errorRecovery: true,
    allowReturnOutsideFunction: true,
    allowImportExportEverywhere: true,
    plugins: pluginsFor(file),
  });
  if (ast.errors && ast.errors.length) {
    const err = new Error(ast.errors[0].message);
    err.recovered = true;
    throw err;
  }
  const imports = new Map(); // module-loading node -> import record
  const bindings = new Map(); // local name -> {pkg, member}
  const results = {}; // pkg -> {imports, calls}
  const ensure = (pkg) => (results[pkg] ??= { imports: [], calls: [] });

  const recordImport = (node, spec, kind, local) => {
    const ref = packageOf(spec);
    if (!ref || !wanted.has(ref.name)) return null;
    let rec = imports.get(node);
    if (!rec) {
      rec = { file, line: node.loc.start.line, kind, specifier: spec, local: null };
      imports.set(node, rec);
      ensure(ref.name).imports.push(rec);
    }
    if (local && rec.local === null) rec.local = local;
    return ref;
  };

  const bind = (local, ref, member) => {
    bindings.set(local, { pkg: ref.name, member: member ?? subpathMember(ref.subpath) });
  };

  const bindPattern = (id, mod) => {
    const ref = recordImport(mod.node, mod.spec, mod.kind, id.type === "Identifier" ? id.name : null);
    if (!ref) return;
    if (id.type === "Identifier") {
      bind(id.name, ref, mod.member);
    } else if (id.type === "ObjectPattern" && mod.member === null) {
      for (const prop of id.properties) {
        if (prop.type !== "ObjectProperty") continue;
        const key = prop.computed ? stringValue(prop.key) : prop.key.name ?? stringValue(prop.key);
        const value = prop.value.type === "AssignmentPattern" ? prop.value.left : prop.value;
        if (key && value.type === "Identifier") {
          bind(value.name, ref, key === "default" ? null : key); // `default` is the whole module
          if (imports.get(mod.node).local === null) imports.get(mod.node).local = value.name;
        }
      }
    }
  };

  // Pass 1: imports and bindings.
  walk(ast.program, (node) => {
    if (node.type === "VariableDeclarator") {
      const mod = moduleRef(node.init);
      if (mod) bindPattern(node.id, mod);
    } else if (node.type === "AssignmentExpression" && node.left.type === "Identifier") {
      const mod = moduleRef(node.right);
      if (mod) bindPattern(node.left, mod);
    } else if (node.type === "ImportDeclaration" && node.importKind !== "type") {
      const specifiers = node.specifiers.filter((s) => s.importKind !== "type");
      if (node.specifiers.length && !specifiers.length) return;
      const first = specifiers[0];
      const ref = recordImport(node, node.source.value, "import", first ? first.local.name : null);
      if (!ref) return;
      for (const s of specifiers) {
        if (s.type === "ImportSpecifier") {
          const imported = s.imported.type === "Identifier" ? s.imported.name : s.imported.value;
          bind(s.local.name, ref, imported === "default" ? null : imported);
        } else {
          bind(s.local.name, ref, null); // default or namespace: the whole module
        }
        if (s !== first) {
          ensure(ref.name).imports.push({ file, line: node.loc.start.line, kind: "import", specifier: node.source.value, local: s.local.name });
        }
      }
    } else if (node.type === "TSImportEqualsDeclaration" && node.importKind !== "type" &&
               node.moduleReference.type === "TSExternalModuleReference") {
      const spec = node.moduleReference.expression.value;
      const ref = recordImport(node, spec, "require", node.id.name);
      if (ref) bind(node.id.name, ref, null);
    } else if ((node.type === "ExportNamedDeclaration" || node.type === "ExportAllDeclaration") && node.source && node.exportKind !== "type") {
      recordImport(node, node.source.value, "import", null);
    } else {
      const mod = moduleRef(node);
      if (mod && mod.node === node) recordImport(node, mod.spec, mod.kind, null);
    }
  });

  // Pass 2: calls and member references through those bindings.
  const callees = new Set();
  // member: the export (or method) used; via: the named export it was reached through, if any.
  const addUse = (pkg, node, member, kind, via = null) => {
    const use = { file, line: node.loc.start.line, member, kind };
    if (via) use.via = via;
    ensure(pkg).calls.push(use);
  };

  walk(ast.program, (node) => {
    if (isCall(node)) {
      const callee = node.callee;
      if (callee.type === "Identifier" && bindings.has(callee.name)) {
        const b = bindings.get(callee.name);
        addUse(b.pkg, node, b.member ?? "default", "call");
      } else if (isMember(callee)) {
        const name = propertyName(callee);
        if (callee.object.type === "Identifier" && bindings.has(callee.object.name)) {
          const b = bindings.get(callee.object.name);
          addUse(b.pkg, node, name ?? "<computed>", "call", b.member);
          callees.add(callee);
        } else {
          const mod = moduleRef(callee.object);
          const ref = mod && packageOf(mod.spec);
          if (ref && wanted.has(ref.name)) {
            addUse(ref.name, node, name ?? "<computed>", "call", mod.member ?? subpathMember(ref.subpath));
            callees.add(callee);
          }
        }
      }
    } else if (isMember(node) && !callees.has(node) && node.object.type === "Identifier" && bindings.has(node.object.name)) {
      const b = bindings.get(node.object.name);
      addUse(b.pkg, node, propertyName(node) ?? "<computed>", "reference", b.member);
    }
  });
  return results;
}

export function analyzeRepo(root, packages) {
  const wanted = new Set(packages);
  const out = { files_parsed: 0, parse_errors: [], packages: {} };
  for (const name of packages) out.packages[name] = { imports: [], calls: [] };
  for (const full of listFiles(root)) {
    const file = relative(root, full).split(sep).join("/");
    let found;
    try {
      found = analyzeSource(readFileSync(full, "utf8"), file, wanted);
    } catch (err) {
      out.parse_errors.push({ file, message: String(err.message).split("\n")[0] });
      continue;
    }
    out.files_parsed += 1;
    for (const [name, data] of Object.entries(found)) {
      out.packages[name].imports.push(...data.imports);
      out.packages[name].calls.push(...data.calls);
    }
  }
  for (const data of Object.values(out.packages)) {
    data.imports.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
    data.calls.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  }
  return out;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

const isMain = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  const root = process.argv[2];
  if (!root) {
    process.stderr.write("usage: node reach.mjs <repoRoot> < {\"packages\": [...]}\n");
    process.exit(2);
  }
  const { packages } = JSON.parse(await readStdin());
  process.stdout.write(JSON.stringify(analyzeRepo(root, packages ?? [])));
}
