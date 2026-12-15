import json

from argon_crs.advisories import advisory_from_osv
from argon_crs.fixes import fixing_versions, latest_is_fix, lowest_fix
from argon_crs.models import Advisory, PackageInfo
from argon_crs.registry import info_from_packument


def recorded(fixtures_dir, name, vuln_ids):
    info = info_from_packument(json.loads((fixtures_dir / "npm" / f"{name}.json").read_text(encoding="utf-8")))
    advs = [advisory_from_osv(json.loads((fixtures_dir / "osv" / "vulns" / f"{i}.json").read_text(encoding="utf-8")), name) for i in vuln_ids]
    return info, advs


def ids_for(fixtures_dir, index):
    response = json.loads((fixtures_dir / "osv" / "querybatch_response.json").read_text(encoding="utf-8"))
    return [v["id"] for v in response["results"][index]["vulns"]]


def adv(*ranges):
    return Advisory(
        id="X", aliases=(), summary="", severity="HIGH",
        ranges=tuple({"type": "SEMVER", "events": e} for e in ranges), versions=(),
    )


def test_lowest_fix_js_yaml_recorded(fixtures_dir):
    # Recorded 2026-12-09: six advisories; the 3.x line is fully fixed at 3.15.2.
    info, advs = recorded(fixtures_dir, "js-yaml", ids_for(fixtures_dir, 0))
    assert lowest_fix("3.13.0", info, advs, same_major=True) == "3.15.2"
    assert lowest_fix("3.13.0", info, advs, same_major=False) == "3.15.2"
    assert latest_is_fix(info, advs) is True


def test_lowest_fix_lodash_recorded(fixtures_dir):
    info, advs = recorded(fixtures_dir, "lodash", ids_for(fixtures_dir, 1))
    fix = lowest_fix("4.17.15", info, advs, same_major=True)
    assert fix is not None and fix not in info.deprecated


def test_only_next_major_fixes():
    info = PackageInfo("p", ("1.0.0", "1.1.0", "2.0.0"), latest="2.0.0")
    advs = [adv([{"introduced": "0"}, {"fixed": "2.0.0"}])]
    assert lowest_fix("1.0.0", info, advs, same_major=True) is None
    assert lowest_fix("1.0.0", info, advs, same_major=False) == "2.0.0"


def test_skips_prerelease_and_deprecated():
    info = PackageInfo(
        "p",
        ("3.13.0", "3.15.2", "3.16.0-beta.1", "3.16.0"),
        latest="3.16.0",
        deprecated=frozenset({"3.15.2"}),
    )
    advs = [adv([{"introduced": "0"}, {"fixed": "3.15.0"}])]
    assert fixing_versions(info, advs) == ["3.16.0"]
    assert lowest_fix("3.13.0", info, advs, same_major=True) == "3.16.0"


def test_latest_not_fix():
    info = PackageInfo("p", ("1.0.0", "1.2.0", "2.0.0"), latest="2.0.0")
    advs = [adv([{"introduced": "0"}, {"fixed": "1.2.0"}]), adv([{"introduced": "2.0.0"}])]
    assert latest_is_fix(info, advs) is False
    assert lowest_fix("1.0.0", info, advs, same_major=False) == "1.2.0"


def test_never_downgrades():
    info = PackageInfo("p", ("3.0.0", "4.0.0", "4.1.0"), latest="4.1.0")
    advs = [adv([{"introduced": "4.0.0"}, {"fixed": "4.1.0"}])]
    assert lowest_fix("4.0.0", info, advs, same_major=False) == "4.1.0"


def test_no_fix_available():
    info = PackageInfo("p", ("1.0.0", "1.1.0"), latest="1.1.0")
    advs = [adv([{"introduced": "0"}])]
    assert fixing_versions(info, advs) == []
    assert lowest_fix("1.0.0", info, advs, same_major=False) is None
    assert latest_is_fix(info, advs) is False
