import pytest

from argon_crs.models import Advisory
from argon_crs.semver import Version, is_affected, semver_distance


def adv(ranges=(), versions=()):
    return Advisory(id="X", aliases=(), summary="", severity="HIGH", ranges=tuple(ranges), versions=tuple(versions))


def semver_range(*events):
    return {"type": "SEMVER", "events": list(events)}


def test_prerelease_below_release():
    assert Version.parse("1.0.0-rc.1") < Version.parse("1.0.0")
    assert Version.parse("1.0.0-alpha") < Version.parse("1.0.0-alpha.1") < Version.parse("1.0.0-beta")
    assert Version.parse("1.0.0-beta.2") < Version.parse("1.0.0-beta.11")
    assert Version.parse("1.0.0-rc.1").is_prerelease
    assert not Version.parse("1.0.0").is_prerelease


def test_numeric_ordering_and_build_metadata():
    assert Version.parse("3.13.0") < Version.parse("3.15.2") < Version.parse("4.0.0")
    assert Version.parse("1.2.3+build.5") == Version.parse("1.2.3")
    assert Version.parse("v1.2.3") == Version.parse("1.2.3")


def test_invalid_version_raises():
    with pytest.raises(ValueError):
        Version.parse("^1.2.3")


def test_is_affected_js_yaml():
    a = adv(
        [
            semver_range({"introduced": "0"}, {"fixed": "3.14.2"}),
            semver_range({"introduced": "4.0.0"}, {"fixed": "4.1.1"}),
        ]
    )
    assert is_affected("3.13.0", a) is True
    assert is_affected("3.14.2", a) is False
    assert is_affected("4.0.0", a) is True
    assert is_affected("4.1.1", a) is False
    assert is_affected("5.0.0", a) is False


def test_last_affected():
    a = adv([semver_range({"introduced": "1.0.0"}, {"last_affected": "1.2.0"})])
    assert is_affected("1.2.0", a) is True
    assert is_affected("1.2.1", a) is False
    assert is_affected("0.9.0", a) is False


def test_no_fix_means_all_later_versions_affected():
    a = adv([semver_range({"introduced": "2.0.0"})])
    assert is_affected("99.0.0", a) is True
    assert is_affected("1.9.9", a) is False


def test_limit_event_caps_range():
    a = adv([semver_range({"introduced": "0"}, {"limit": "2.0.0"})])
    assert is_affected("1.5.0", a) is True
    assert is_affected("2.0.0", a) is False


def test_explicit_versions_list():
    a = adv(versions=("2.0.0",))
    assert is_affected("2.0.0", a) is True
    assert is_affected("2.0.1", a) is False


def test_git_ranges_ignored():
    a = adv([{"type": "GIT", "repo": "x", "events": [{"introduced": "0"}]}])
    assert is_affected("1.0.0", a) is False


def test_distance():
    assert semver_distance("3.13.0", "3.15.2") == "minor"
    assert semver_distance("3.13.0", "4.3.2") == "major"
    assert semver_distance("0.4.23", "0.5.0") == "major"
    assert semver_distance("4.17.15", "4.17.21") == "patch"
    assert semver_distance("1.0.0", "1.0.0") == "none"
    assert semver_distance("0.0.3", "0.0.4") == "major"


@pytest.mark.parametrize("version, rng, expected", [
    # npm: a prerelease matches only a range that names the same major.minor.patch with a prerelease
    ("2.8.0-dev.20180224", ">=2.0.0 || >=2.0.0-dev || >=2.3.0-dev", False),
    ("2.3.0-dev.5", ">=2.3.0-dev", True),
    ("1.2.3-beta.2", "^1.2.3-beta.1", True),
    ("1.2.3-alpha", "^1.2.3-beta.1", False),
    ("1.2.4-beta", "^1.2.3", False),
    ("1.2.3-beta.1", "1.2.3-beta.1", True),
    ("2.0.0", ">=2.0.0-dev", True),
    ("1.9.9", "<2.0.0-0", True),
])
def test_satisfies_prereleases_like_npm(version, rng, expected):
    from argon_crs.semver import satisfies

    assert satisfies(version, rng) is expected


def test_satisfies_can_include_prereleases():
    from argon_crs.semver import satisfies

    assert satisfies("1.2.4-beta", "^1.2.3", include_prerelease=True)
