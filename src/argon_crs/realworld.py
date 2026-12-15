"""Choosing real open-source repositories for the real-world check, and fetching them at pinned commits.

Selection is mechanical (GitHub code search, then the filters below) so it can be repeated. Nothing
from a fetched repository is executed outside the sandbox: cloning runs no repository code, the
scanner and the Babel helper only read files.
"""

from __future__ import annotations

import base64
import re
import json
import subprocess
from pathlib import Path

from .sandbox import NPM_DEFAULT_TEST

# Tests that need a browser, a database or other services cannot pass with --network none.
SERVICE_WORDS = ("karma", "docker", "mongo", "redis", "postgres", "mysql", "puppeteer", "playwright", "cypress",
                 "selenium", "webdriver", "electron", "testcafe", "nightwatch", "browserstack", "saucelabs")
# Dependencies that need install scripts (native builds or downloads); install scripts are skipped.
NATIVE_DEPS = ("node-sass", "sharp", "bcrypt", "canvas", "sqlite3", "fibers", "puppeteer", "electron", "playwright",
               "node-gyp", "grpc", "re2", "deasync", "cypress", "phantomjs", "phantomjs-prebuilt", "chromedriver",
               "geckodriver", "leveldown", "fsevents")
LANGUAGES = ("JavaScript", "TypeScript")
MAX_SIZE_KB = 30_000


def screen_manifest(manifest: dict) -> tuple[bool, str]:
    scripts = manifest.get("scripts") or {}
    test = (scripts.get("test") or "").strip()
    if not test or test == NPM_DEFAULT_TEST:
        return False, "no test script"
    if manifest.get("workspaces"):
        return False, "workspaces"
    run = " ".join(str(scripts.get(k, "")) for k in ("pretest", "test", "posttest")).lower()
    for word in SERVICE_WORDS:
        if word in run:
            return False, f"test needs a browser or service: {word}"
    deps = {**(manifest.get("dependencies") or {}), **(manifest.get("devDependencies") or {})}
    for name in NATIVE_DEPS:
        if name in deps:
            return False, f"native or downloading dependency: {name}"
    if not manifest.get("dependencies"):
        return False, "no dependencies"
    return True, "ok"


def screen_repo(meta: dict) -> tuple[bool, str]:
    if meta.get("fork"):
        return False, "fork"
    if meta.get("disabled"):
        return False, "disabled"
    if meta.get("size", 0) > MAX_SIZE_KB:
        return False, "too large"
    if meta.get("language") not in LANGUAGES:
        return False, f"language {meta.get('language')}"
    return True, "ok"


def _gh(*args: str) -> dict | list | None:
    done = subprocess.run(["gh", "api", *args], capture_output=True, text=True, encoding="utf-8", check=False)
    if done.returncode != 0:
        return None
    return json.loads(done.stdout)


def search_candidates(packages: list[str], per_query: int = 30) -> list[str]:
    """Repositories whose root package.json lists one of `packages` (GitHub code search, best match order)."""
    seen: dict[str, None] = {}
    for name in packages:
        page = _gh("-X", "GET", "search/code", "-f", f'q="\\"{name}\\":" filename:package.json',
                   "-f", f"per_page={per_query}")
        for item in (page or {}).get("items", []):
            if item.get("path") == "package.json":
                seen.setdefault(item["repository"]["full_name"], None)
    return list(seen)


def check_candidate(full_name: str) -> dict:
    """Metadata and manifest checks through the GitHub API; returns {repo, ok, reason, ...}."""
    meta = _gh(f"repos/{full_name}")
    if not meta:
        return {"repo": full_name, "ok": False, "reason": "metadata unavailable"}
    ok, why = screen_repo(meta)
    if not ok:
        return {"repo": full_name, "ok": False, "reason": why}
    branch = meta["default_branch"]
    pkg = _gh(f"repos/{full_name}/contents/package.json?ref={branch}")
    lock = _gh(f"repos/{full_name}/contents/package-lock.json?ref={branch}")
    if not pkg:
        return {"repo": full_name, "ok": False, "reason": "no root package.json"}
    if not lock:
        return {"repo": full_name, "ok": False, "reason": "no package-lock.json"}
    try:
        manifest = json.loads(base64.b64decode(pkg["content"]).decode("utf-8-sig"))
    except (ValueError, KeyError):
        return {"repo": full_name, "ok": False, "reason": "unreadable package.json"}
    ok, why = screen_manifest(manifest)
    return {"repo": full_name, "ok": ok, "reason": why, "branch": branch, "stars": meta.get("stargazers_count", 0),
            "pushed_at": meta.get("pushed_at"), "license": (meta.get("license") or {}).get("spdx_id")}


def fetch(full_name: str, dest: Path, commit: str | None = None) -> str:
    """Shallow clone without submodules; check out `commit` if given. Returns the checked-out commit."""
    dest = Path(dest)
    url = f"https://github.com/{full_name}.git"
    if not dest.exists():
        subprocess.run(["git", "clone", "--quiet", "--depth", "1", "--no-recurse-submodules", url, str(dest)],
                       check=True, capture_output=True, text=True)
    if commit:
        head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        if head.stdout.strip() != commit:
            subprocess.run(["git", "-C", str(dest), "fetch", "--quiet", "--depth", "1", "origin", commit],
                           check=True, capture_output=True, text=True)
            subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", commit], check=True, capture_output=True, text=True)
    return subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()


# Licenses that clearly allow anyone to use, run and modify the code. Anything else is skipped:
# no license means all rights reserved, and copyleft or custom terms are left out to stay on the safe side.
ALLOWED_LICENSES = frozenset({"MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "0BSD", "Unlicense", "CC0-1.0"})
OPTOUT_TOPICS = frozenset({"no-ai", "noai", "no-ml", "noml", "do-not-train", "no-ai-training", "ai-opt-out"})
_AI_TERM = re.compile(r"\b(ai|a\.i\.|artificial intelligence|machine[- ]learning|ml|llms?|large language models?|"
                      r"generative|chatgpt|copilot|gpt|neural|training data|train(?:ing)?)\b", re.IGNORECASE)
_RESTRICT = re.compile(r"\b(not|no|never|prohibit\w*|forbid\w*|disallow\w*|opt[- ]?out|refuse\w*|without (?:prior |written )?permission)\b",
                       re.IGNORECASE)
_NOAI_TAG = re.compile(r"(?<![\w-])#?no-?ai(?![\w-])", re.IGNORECASE)


def screen_license(spdx: str | None) -> tuple[bool, str]:
    if not spdx:
        return False, "no license (all rights reserved)"
    if spdx == "NOASSERTION":
        return False, f"license not recognised: {spdx}"
    if spdx not in ALLOWED_LICENSES:
        return False, f"license not on the allow list: {spdx}"
    return True, "ok"


def find_ai_optout(text: str, topics: list[str]) -> str | None:
    """Return the topic or sentence that asks for the code not to be used with AI/ML, else None.

    Deliberately broad: any sentence that mentions AI/ML together with a restriction word is flagged,
    and the repository is skipped. False positives only cost a candidate.
    """
    for topic in topics:
        if topic.lower() in OPTOUT_TOPICS:
            return f"topic: {topic}"
    if _NOAI_TAG.search(text):
        return _NOAI_TAG.search(text).group(0)
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        if _AI_TERM.search(sentence) and _RESTRICT.search(sentence):
            return sentence.strip()[:200]
    return None


def ai_optout_for(full_name: str) -> str | None:
    """Look for an AI opt-out in the repository's topics, README, LICENSE and an ai.txt file."""
    topics = (_gh(f"repos/{full_name}/topics") or {}).get("names", [])
    texts = []
    for endpoint in (f"repos/{full_name}/readme", f"repos/{full_name}/license"):
        doc = _gh(endpoint)
        if doc and doc.get("content"):
            texts.append(base64.b64decode(doc["content"]).decode("utf-8", "replace"))
    if _gh(f"repos/{full_name}/contents/ai.txt"):
        return "ai.txt present (manual review needed)"
    return find_ai_optout("\n".join(texts), topics)


def anonymize_rows(rows: list[dict], order: list[str]) -> tuple[list[dict], dict[str, str]]:
    """Replace repository names with rw-01, rw-02... (in `order`) and drop test output, for publishing."""
    mapping = {name: f"rw-{i:02d}" for i, name in enumerate(order, 1)}
    out = []
    for row in rows:
        clean = {k: v for k, v in row.items() if k != "log_tail"}
        clean["repo"] = mapping[row["repo"]]
        out.append(clean)
    return out, mapping


# What a repository's `npm test` actually checks. A run "passes" only in the sense its test command
# allows: an `echo` passes whatever the code does, a linter only checks style and syntax.
LINT_TOOLS = frozenset({"eslint", "jshint", "jscs", "tslint", "standard", "semistandard", "prettier", "xo"})
QUIET_TOOLS = frozenset({"echo", "exit", "true", "false", "rimraf", "rm", "del", "del-cli", "mkdir", "cp", "mv",
                         "cd", "shx", "tsc", "tspc", "babel", "webpack", "rollup", "cat", "printf"})
WRAPPERS = frozenset({"npx", "cross-env", "nyc", "c8", "env", "dotenv", "istanbul"})
GRUNT_TESTS = frozenset({"mochatest", "mocha", "simplemocha", "mocha_istanbul", "jasmine", "jasmine_node",
                         "nodeunit", "karma", "jest", "ava", "tape", "qunit"})
_SPLIT = re.compile(r"&&|\|\||;|\|")
_GRUNT_TASK = re.compile(r"registerTask\(\s*['\"]([\w:-]+)['\"]\s*,\s*(?:['\"][^'\"]*['\"]\s*,\s*)?\[([^\]]*)\]")


def _grunt_kinds(repo: Path, tasks: list[str], seen: set[str]) -> set[str]:
    try:
        text = (repo / "Gruntfile.js").read_text(encoding="utf-8")
    except OSError:
        return set()
    aliases = {name: re.findall(r"['\"]([\w:-]+)['\"]", body) for name, body in _GRUNT_TASK.findall(text)}
    kinds: set[str] = set()
    for task in tasks:
        base = task.split(":", 1)[0]
        if base in seen:
            continue
        seen.add(base)
        if base in aliases:
            kinds |= _grunt_kinds(repo, aliases[base], seen)
        elif base.lower() in LINT_TOOLS:
            kinds.add("lint")
        elif base.lower() in GRUNT_TESTS:
            kinds.add("tests")
    return kinds


def _command_kinds(repo: Path, scripts: dict, script: str, seen: set[str]) -> set[str]:
    if script in seen or script not in scripts:
        return set()
    seen = seen | {script}
    kinds: set[str] = set()
    for part in _SPLIT.split(str(scripts[script])):
        words = part.split()
        while words and ("=" in words[0] or words[0] in WRAPPERS):
            words = words[1:]
        if not words:
            continue
        tool = words[0].replace("\\", "/").rsplit("/", 1)[-1]
        args = [w for w in words[1:] if not w.startswith("-")]
        if tool in ("npm", "yarn", "pnpm"):
            target = args[1] if args[:1] == ["run"] and len(args) > 1 else (args[0] if args else "")
            kinds |= _command_kinds(repo, scripts, target, seen)
        elif tool == "grunt":
            kinds |= _grunt_kinds(repo, args or ["default"], set())
        elif tool in LINT_TOOLS:
            kinds.add("lint")
        elif tool not in QUIET_TOOLS:
            kinds.add("tests")
    return kinds


def classify_test_command(repo: Path) -> str:
    """'tests' if `npm test` runs a test runner or script, 'lint' if it only runs linters, else 'none'."""
    manifest = json.loads((Path(repo) / "package.json").read_text(encoding="utf-8"))
    scripts = manifest.get("scripts") or {}
    kinds: set[str] = set()
    for name in ("pretest", "test", "posttest"):
        kinds |= _command_kinds(Path(repo), scripts, name, set())
    return "tests" if "tests" in kinds else ("lint" if "lint" in kinds else "none")
