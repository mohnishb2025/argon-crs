import pytest

from argon_crs.lockfile import LockfileError, parse_lockfile
from argon_crs.models import Dependency


def by_name(deps):
    out = {}
    for d in deps:
        out.setdefault(d.name, []).append(d)
    return out


def test_v3_acme(fixtures_dir):
    deps = parse_lockfile(fixtures_dir / "lock" / "v3")
    assert Dependency("js-yaml", "3.13.0", direct=True, dev=False, lock_path="node_modules/js-yaml") in deps
    assert Dependency("lodash", "4.17.15", direct=True, dev=False, lock_path="node_modules/lodash") in deps
    names = by_name(deps)
    assert names["argparse"][0].direct is False
    assert names["sprintf-js"][0].direct is False


def test_v1_nested_dev(fixtures_dir):
    deps = parse_lockfile(fixtures_dir / "lock" / "v1")
    names = by_name(deps)
    assert sorted(d.version for d in names["b"]) == ["1.5.0", "2.0.0"]
    top_b = next(d for d in names["b"] if d.version == "2.0.0")
    nested_b = next(d for d in names["b"] if d.version == "1.5.0")
    assert top_b.direct is True and top_b.lock_path == "node_modules/b"
    assert nested_b.direct is False and nested_b.lock_path == "node_modules/a/node_modules/b"
    mocha = names["mocha"][0]
    assert mocha.dev is True and mocha.direct is True


def test_v1_skips_file_versions(fixtures_dir):
    names = by_name(parse_lockfile(fixtures_dir / "lock" / "v1"))
    assert "local-thing" not in names


def test_scoped_name(fixtures_dir):
    names = by_name(parse_lockfile(fixtures_dir / "lock" / "v3_alias_link"))
    x = names["@other/x"][0]
    assert x.version == "0.3.0" and x.dev is True and x.direct is False
    assert names["@scope/pkg"][0].direct is True


def test_skips_link_and_file_and_git(fixtures_dir):
    names = by_name(parse_lockfile(fixtures_dir / "lock" / "v3_alias_link"))
    assert "mylib" not in names
    assert "gitdep" not in names


def test_alias_uses_real_name(fixtures_dir):
    names = by_name(parse_lockfile(fixtures_dir / "lock" / "v3_alias_link"))
    assert "foo" not in names
    bar = names["bar"][0]
    assert bar.version == "1.2.3" and bar.direct is True and bar.lock_path == "node_modules/foo"


def test_missing_lockfile_raises(fixtures_dir):
    with pytest.raises(LockfileError, match="package-lock.json"):
        parse_lockfile(fixtures_dir / "lock" / "missing")


def test_unparsable_lockfile_raises(tmp_path):
    (tmp_path / "package-lock.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(LockfileError, match="package-lock.json"):
        parse_lockfile(tmp_path)
