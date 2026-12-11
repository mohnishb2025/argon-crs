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
