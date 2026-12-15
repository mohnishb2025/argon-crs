import json

import pytest

from argon_crs.actions import ACTIONS, Candidate, apply, candidates
from argon_crs.models import Dependency, PackageInfo
from argon_crs.reachability import Reachability
from argon_crs.scanner import Finding


def finding(fix_same=None, fix_any=None, latest="9.0.0", latest_is_fix=False, dev=False, name="pkg", version="1.0.0", key=None):
    dep = Dependency(name, version, direct=True, dev=dev, lock_path=f"node_modules/{key or name}")
    info = PackageInfo(name, (version, "1.2.0", "2.0.0", "9.0.0"), latest=latest)
    return Finding(dep, [], info, [], fix_same, fix_any, latest_is_fix)


def reach(level="vulnerable_call", has_symbol_data=True, complete=True):
    return Reachability(level, has_symbol_data, complete)


def names(cands):
    return [c.action for c in cands]


def test_action_order_constant():
    assert ACTIONS == ("bump_min_same_major", "bump_min_fix", "bump_latest", "remove_unused", "suppress")


def test_all_bumps_distinct():
    cands = candidates(finding("1.2.0", "1.2.0", latest="2.0.0", latest_is_fix=True), reach())
    # same-major and any-major fix are the same version, so bump_min_fix merges into the first
    assert names(cands) == ["bump_min_same_major", "bump_latest"]
    assert cands[0].merged == ("bump_min_fix",)
    assert (cands[0].to_version, cands[0].distance) == ("1.2.0", "minor")
    assert (cands[1].to_version, cands[1].distance) == ("2.0.0", "major")


def test_no_same_major_fix():
    cands = candidates(finding(None, "2.0.0", latest="9.0.0", latest_is_fix=True), reach())
    assert names(cands) == ["bump_min_fix", "bump_latest"]


def test_latest_not_a_fix_masked():
    cands = candidates(finding("1.2.0", "1.2.0", latest_is_fix=False), reach())
    assert "bump_latest" not in names(cands)


def test_no_fix_at_all():
    assert candidates(finding(None, None, latest_is_fix=False), reach()) == []


def test_not_imported_allows_remove_and_suppress():
    cands = candidates(finding("1.2.0", "1.2.0"), reach("not_imported", has_symbol_data=False))
    assert names(cands) == ["bump_min_same_major", "remove_unused", "suppress"]
    remove = cands[1]
    assert remove.to_version is None and remove.distance == "none"


def test_imported_with_symbol_data_allows_suppress_only():
    cands = candidates(finding("1.2.0", "1.2.0"), reach("imported", has_symbol_data=True))
    assert names(cands) == ["bump_min_same_major", "suppress"]


def test_imported_without_symbol_data_no_suppress():
    cands = candidates(finding("1.2.0", "1.2.0"), reach("imported", has_symbol_data=False))
    assert names(cands) == ["bump_min_same_major"]


def test_vulnerable_call_no_suppress():
    assert "suppress" not in names(candidates(finding("1.2.0", "1.2.0"), reach("vulnerable_call")))


def test_incomplete_parse_masks_remove_and_suppress():
    cands = candidates(finding("1.2.0", "1.2.0"), reach("not_imported", complete=False))
    assert names(cands) == ["bump_min_same_major"]


def test_dev_dependency_same_rules():
    cands = candidates(finding("1.2.0", "1.2.0", dev=True), reach("not_imported"))
    assert names(cands) == ["bump_min_same_major", "remove_unused", "suppress"]


def write_manifest(tmp_path, data, indent=2):
    (tmp_path / "package.json").write_text(json.dumps(data, indent=indent) + "\n", encoding="utf-8")


def read_text(tmp_path):
    return (tmp_path / "package.json").read_text(encoding="utf-8")


def cand(action, to=None, package="js-yaml", key="js-yaml"):
    return Candidate(action, package, "3.13.0", to, "minor" if to else "none", manifest_key=key)


def test_apply_bump_keeps_indent_and_newline(tmp_path):
    write_manifest(tmp_path, {"name": "a", "dependencies": {"js-yaml": "3.13.0", "lodash": "4.17.15"}})
    apply(cand("bump_min_same_major", "3.15.2"), tmp_path)
    text = read_text(tmp_path)
    assert text.endswith("}\n")
    assert '\n  "dependencies": {\n    "js-yaml": "3.15.2",' in text


def test_apply_keeps_four_space_indent(tmp_path):
    write_manifest(tmp_path, {"dependencies": {"js-yaml": "^3.13.0"}}, indent=4)
    apply(cand("bump_latest", "5.6.0"), tmp_path)
    assert '\n    "dependencies": {\n        "js-yaml": "5.6.0"' in read_text(tmp_path)


def test_apply_dev_dependency_stays_in_section(tmp_path):
    write_manifest(tmp_path, {"devDependencies": {"js-yaml": "3.13.0"}})
    apply(cand("bump_min_fix", "3.15.2"), tmp_path)
    data = json.loads(read_text(tmp_path))
    assert data == {"devDependencies": {"js-yaml": "3.15.2"}}


def test_apply_remove(tmp_path):
    write_manifest(tmp_path, {"dependencies": {"js-yaml": "3.13.0", "lodash": "4.17.15"}})
    apply(cand("remove_unused", package="lodash", key="lodash"), tmp_path)
    assert json.loads(read_text(tmp_path)) == {"dependencies": {"js-yaml": "3.13.0"}}


def test_apply_suppress_changes_nothing(tmp_path):
    write_manifest(tmp_path, {"dependencies": {"js-yaml": "3.13.0"}})
    before = read_text(tmp_path)
    apply(cand("suppress"), tmp_path)
    assert read_text(tmp_path) == before


def test_apply_alias_keeps_npm_prefix(tmp_path):
    write_manifest(tmp_path, {"dependencies": {"yml": "npm:js-yaml@3.13.0"}})
    apply(cand("bump_min_fix", "3.15.2", key="yml"), tmp_path)
    assert json.loads(read_text(tmp_path)) == {"dependencies": {"yml": "npm:js-yaml@3.15.2"}}


def test_apply_missing_package_raises(tmp_path):
    write_manifest(tmp_path, {"dependencies": {}})
    with pytest.raises(KeyError):
        apply(cand("bump_min_fix", "3.15.2"), tmp_path)


def test_candidate_manifest_key_from_lock_path():
    cands = candidates(finding("3.15.2", "3.15.2", name="js-yaml", version="3.13.0", key="yml"), reach())
    assert cands[0].manifest_key == "yml"


@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_apply_preserves_line_endings(tmp_path, eol):
    text = '{\n  "dependencies": {\n    "js-yaml": "3.13.0"\n  }\n}\n'.replace("\n", eol)
    (tmp_path / "package.json").write_bytes(text.encode("utf-8"))
    apply(cand("bump_min_fix", "3.15.2"), tmp_path)
    raw = (tmp_path / "package.json").read_bytes().decode("utf-8")
    assert raw == text.replace("3.13.0", "3.15.2")


def test_never_bumps_to_current_or_lower_version():
    cands = candidates(finding(None, None, latest="1.0.0", latest_is_fix=True), reach())
    assert cands == []


def test_unresolved_use_masks_suppress():
    r = Reachability("imported", True, True, unresolved=True)
    assert "suppress" not in names(candidates(finding("1.2.0", "1.2.0"), r))
