import json
import pytest

from argon_crs.realworld import screen_manifest, screen_repo


def manifest(**kw):
    base = {"name": "x", "scripts": {"test": "mocha"}, "dependencies": {"lodash": "^4.17.15"}}
    base.update(kw)
    return base


def test_plain_repo_passes():
    assert screen_manifest(manifest()) == (True, "ok")


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"scripts": {}}, "no test script"),
        ({"scripts": {"test": 'echo "Error: no test specified" && exit 1'}}, "no test script"),
        ({"workspaces": ["packages/*"]}, "workspaces"),
        ({"scripts": {"test": "karma start"}}, "test needs a browser or service: karma"),
        ({"scripts": {"test": "docker compose up && mocha"}}, "test needs a browser or service: docker"),
        ({"devDependencies": {"puppeteer": "^1.0.0"}}, "native or downloading dependency: puppeteer"),
        ({"dependencies": {"bcrypt": "^5.0.0", "lodash": "^4.17.15"}}, "native or downloading dependency: bcrypt"),
        ({"dependencies": {}}, "no dependencies"),
    ],
)
def test_rejections(change, reason):
    ok, why = screen_manifest(manifest(**change))
    assert ok is False and why == reason


def test_pretest_script_is_checked_too():
    ok, why = screen_manifest(manifest(scripts={"test": "mocha", "pretest": "docker build ."}))
    assert (ok, why) == (False, "test needs a browser or service: docker")


def test_screen_repo_metadata():
    good = {"fork": False, "size": 1200, "language": "JavaScript", "disabled": False}
    assert screen_repo(good) == (True, "ok")
    assert screen_repo({**good, "fork": True}) == (False, "fork")
    assert screen_repo({**good, "size": 90_000}) == (False, "too large")
    assert screen_repo({**good, "language": "Go"}) == (False, "language Go")


from argon_crs.realworld import ALLOWED_LICENSES, find_ai_optout, screen_license


@pytest.mark.parametrize("spdx", ["MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "0BSD", "Unlicense", "CC0-1.0"])
def test_permissive_licenses_allowed(spdx):
    assert screen_license(spdx) == (True, "ok")
    assert spdx in ALLOWED_LICENSES


@pytest.mark.parametrize("spdx,reason", [
    (None, "no license (all rights reserved)"),
    ("NOASSERTION", "license not recognised: NOASSERTION"),
    ("GPL-3.0", "license not on the allow list: GPL-3.0"),
    ("AGPL-3.0", "license not on the allow list: AGPL-3.0"),
])
def test_other_licenses_rejected(spdx, reason):
    assert screen_license(spdx) == (False, reason)


@pytest.mark.parametrize("text", [
    "This code may not be used for AI training.",
    "Do not use this repository to train machine learning models.",
    "NO AI: you are not permitted to use this project with LLMs.",
    "Use of this software for training artificial intelligence is prohibited.",
    "#noai",
])
def test_ai_optout_detected(text):
    hit = find_ai_optout(text, topics=[])
    assert hit is not None


def test_ai_optout_topic_detected():
    assert find_ai_optout("A small library.", topics=["javascript", "no-ai"]) == "topic: no-ai"


@pytest.mark.parametrize("text", [
    "A tiny AI-free utility for parsing YAML.",  # describes the code, not a restriction
    "We use machine learning to rank results.",
    "MIT License. Permission is hereby granted, free of charge, to any person obtaining a copy",
    "Train schedules for the AIrport express.",
])
def test_ordinary_text_not_flagged(text):
    assert find_ai_optout(text, topics=[]) is None


from argon_crs.realworld import anonymize_rows


def test_anonymize_rows_replaces_names_and_drops_logs():
    rows = [
        {"repo": "b__two", "package": "lodash", "action": "bump_latest", "status": "ok", "log_tail": "secret path /home/x"},
        {"repo": "a__one", "package": "qs", "action": "baseline", "status": "ok", "log_tail": "..."},
        {"repo": "b__two", "package": "qs", "action": "suppress", "status": "not_run"},
    ]
    out, mapping = anonymize_rows(rows, order=["b__two", "a__one"])
    assert mapping == {"b__two": "rw-01", "a__one": "rw-02"}
    assert [r["repo"] for r in out] == ["rw-01", "rw-02", "rw-01"]
    assert all("log_tail" not in r for r in out)
    assert out[0]["package"] == "lodash" and out[0]["status"] == "ok"
    assert rows[0]["repo"] == "b__two"  # input not modified


from argon_crs.realworld import classify_test_command


def write_repo(tmp_path, scripts, gruntfile=None):
    (tmp_path / "package.json").write_text(json.dumps({"name": "x", "scripts": scripts}), encoding="utf-8")
    if gruntfile is not None:
        (tmp_path / "Gruntfile.js").write_text(gruntfile, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("scripts, kind", [
    ({"test": "echo \"Testing is just build at the moment\""}, "none"),
    ({}, "none"),
    ({"test": "eslint --ext .js ./ --fix && echo '\n done \n'"}, "lint"),
    ({"test": "jest"}, "tests"),
    ({"test": "rimraf dist coverage && jest --coverage"}, "tests"),
    ({"test": "./node_modules/mocha/bin/mocha ./test"}, "tests"),
    ({"test": "cross-env NODE_ENV=test nyc mocha"}, "tests"),
    ({"test": "tsc"}, "none"),
    ({"test": "npm run lint", "lint": "eslint ."}, "lint"),
    ({"test": "npm run lint && npm run unit", "lint": "eslint .", "unit": "vitest run"}, "tests"),
    ({"pretest": "npm run lint", "lint": "eslint .", "test": "jest"}, "tests"),
    ({"test": "npm run test"}, "none"),  # a script that calls itself checks nothing
])
def test_test_kind(tmp_path, scripts, kind):
    assert classify_test_command(write_repo(tmp_path, scripts)) == kind


GRUNTFILE = """
module.exports = function (grunt) {
  grunt.registerTask("default", ["eslint"]);
  grunt.registerTask('test', ['jshint', 'mochaTest']);
  grunt.registerTask("ci", ["test"]);
};
"""


@pytest.mark.parametrize("command, kind", [("grunt", "lint"), ("grunt test", "tests"), ("grunt ci", "tests")])
def test_test_kind_reads_grunt_tasks(tmp_path, command, kind):
    assert classify_test_command(write_repo(tmp_path, {"test": command}, GRUNTFILE)) == kind


def test_test_kind_unknown_grunt_task_is_not_counted(tmp_path):
    assert classify_test_command(write_repo(tmp_path, {"test": "grunt"}, "module.exports = () => {};")) == "none"
