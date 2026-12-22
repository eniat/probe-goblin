from __future__ import annotations

import json
import os
import time

import httpx
import pytest
import respx

from probegoblin.intelligence import endoflife, epss_kev, lookup, npm_registry, nvd, osv, snyk
from probegoblin.intelligence import versions as v
from probegoblin.intelligence.cache import IntelClient, SourceError
from probegoblin.intelligence.cvss import base_score
from tests.conftest import FIXTURES, run

INTEL = FIXTURES / "intel"


def load(name):
    return json.loads((INTEL / name).read_text())


@pytest.fixture
def client(tmp_path):
    return IntelClient(cache_dir=tmp_path)


# Versions and ranges


def test_parse_versions():
    assert str(v.parse("1.12")) == "1.12.0"
    assert str(v.parse("v3.0.0-rc.1")) == "3.0.0-rc.1"
    assert str(v.parse("1.2.3.4")) == "1.2.3"
    assert v.parse("latest") is None
    assert v.parse("") is None


def test_compare_uses_semver_not_strings():
    assert v.compare("1.10.0", "1.9.0") == 1
    assert v.compare("3.5.0-beta", "3.5.0") == -1


EVENTS = [{"introduced": "1.12.0"}, {"fixed": "3.5.0"}]


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1.12.4", True),  # in range
        ("1.12.0", True),  # lower boundary included
        ("3.5.0", False),  # fixed version excluded
        ("3.4.1", True),  # just below the fix
        ("1.11.3", False),  # below introduced
        ("3.5.0-beta.1", True),  # pre-release of the fixed version is still affected
        ("4.0.0", False),  # out of range
        ("not-a-version", False),  # unknown version never matches
    ],
)
def test_osv_range(version, expected):
    assert v.in_osv_range(version, EVENTS) is expected


def test_osv_last_affected_and_zero():
    assert v.in_osv_range("2.0.0", [{"introduced": "0"}, {"last_affected": "2.0.0"}])
    assert not v.in_osv_range("2.0.1", [{"introduced": "0"}, {"last_affected": "2.0.0"}])
    assert v.osv_range_label(EVENTS) == (">=1.12.0 <3.5.0", "3.5.0")


def test_nvd_range():
    match = {"versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"}
    assert v.in_nvd_range("1.18.0", match)
    assert not v.in_nvd_range("1.20.1", match)
    assert v.in_nvd_range("1.18.0", {"criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"})
    assert not v.in_nvd_range("1.18.0", {"criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"})


def test_cvss_scores_match_published():
    assert base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:N") == 6.9
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L") == 7.7
    assert base_score("CVSS:4.0/AV:N") is None


# Sources, with real captured responses


def test_osv_parse_checks_range_itself():
    data = load("osv_GHSA-gxr4-xjj5-5px2.json")
    vuln = osv.parse_vuln(data, "jquery", "1.12.4")
    assert vuln.label == "CVE-2020-11022" and vuln.fixed == "3.5.0" and vuln.cvss_score == 6.9
    assert osv.parse_vuln(data, "jquery", "3.5.0") is None
    assert osv.parse_vuln(data, "jquery", "1.11.0") is None


@respx.mock
def test_osv_lookup(client):
    respx.post("https://api.osv.dev/v1/querybatch").respond(json=load("osv_querybatch.json"))
    for path in INTEL.glob("osv_GHSA-*.json"):
        respx.get(f"https://api.osv.dev/v1/vulns/{path.stem[4:]}").respond(json=load(path.name))
    respx.get(url__startswith="https://api.osv.dev/v1/vulns/").respond(404)
    found = run(osv.lookup(client, [("jquery", "1.12.4"), ("lodash", "4.17.21")]))
    labels = {x.label for x in found[("jquery", "1.12.4")]}
    assert labels == {"CVE-2019-11358", "CVE-2020-11022", "CVE-2020-11023", "CVE-2015-9251"}


@respx.mock
def test_npm_and_eol(client):
    respx.get("https://registry.npmjs.org/jquery").respond(json=load("npm_jquery.json"))
    info = run(npm_registry.info(client, "jquery", "1.12.4"))
    assert info.latest == "4.1.0" and info.latest_date == "2026-11-17"
    assert info.version_date == "2016-05-20"
    data = load("eol_jquery.json")
    assert endoflife.status_for(data, "4.1.0") == "supported"
    assert endoflife.status_for(data, "3.7.1").startswith("security fixes only")
    assert endoflife.status_for(data, "1.12.4").startswith("EOL")


@respx.mock
def test_epss_and_kev(client):
    respx.get(url__startswith="https://api.first.org/data/v1/epss").respond(json=load("epss.json"))
    respx.get(epss_kev.KEV).respond(json=load("kev.json"))
    scores = run(epss_kev.epss(client, ["CVE-2020-11022", "CVE-2020-11023"]))
    assert scores["CVE-2020-11022"][0] == pytest.approx(0.99215)
    assert "CVE-2020-11023" in run(epss_kev.kev(client))


def test_nvd_parse_real_response():
    cves = nvd.parse(load("nvd_nginx.json"), "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "1.18.0")
    ids = {c.id for c in cves}
    assert "CVE-2021-23017" in ids
    assert all(c.id.startswith("CVE-") for c in cves)
    assert nvd.cpe_with_version("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "1.18.0") == (
        "cpe:2.3:a:f5:nginx:1.18.0"
    )


def test_nvd_needs_key(client, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert run(nvd.lookup(client, "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "1.18.0")) == []


def test_github_and_snyk_parsers_follow_documented_shape():
    github = [
        {
            "ghsa_id": "GHSA-xxxx",
            "cve_id": "CVE-2020-1",
            "summary": "s",
            "severity": "high",
            "cvss": {"score": 7.5, "vector_string": "CVSS:3.1/..."},
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "npm", "name": "x"},
                    "vulnerable_version_range": "< 2.0.0",
                    "first_patched_version": "2.0.0",
                }
            ],
        }
    ]
    vuln = snyk.parse_github(github, "x")[0]
    assert vuln.cves == ["CVE-2020-1"] and vuln.fixed == "2.0.0" and vuln.sources == ["GitHub"]
    data = {
        "data": [{"id": "SNYK-1", "attributes": {"title": "t", "problems": [{"id": "CVE-2020-1"}]}}]
    }
    assert snyk.parse_snyk(data)[0].cves == ["CVE-2020-1"]


def test_merge_deduplicates_by_cve():
    a = osv.Vuln(id="GHSA-1", cves=["CVE-1"], sources=["OSV"])
    b = osv.Vuln(id="GHSA-1", cves=["CVE-1"], fixed="2.0.0", sources=["GitHub"])
    merged = lookup.merge([a], [b])
    assert (
        len(merged) == 1 and merged[0].sources == ["OSV", "GitHub"] and merged[0].fixed == "2.0.0"
    )


# Cache


@respx.mock
def test_cache_24h(client, tmp_path):
    route = respx.get("https://registry.npmjs.org/x").respond(json={"a": 1})
    assert run(client.json("npm", "https://registry.npmjs.org/x")) == {"a": 1}
    assert run(client.json("npm", "https://registry.npmjs.org/x")) == {"a": 1}
    assert route.call_count == 1
    for path in tmp_path.rglob("*.json"):
        old = time.time() - 25 * 3600
        os.utime(path, (old, old))
    run(client.json("npm", "https://registry.npmjs.org/x"))
    assert route.call_count == 2


def test_only_allowed_hosts(client):
    with pytest.raises(SourceError):
        run(client.json("x", "https://app.example.com/api"))


@respx.mock
def test_unreachable_source_is_reported_and_others_continue(client):
    respx.post("https://api.osv.dev/v1/querybatch").mock(side_effect=httpx.ConnectError("down"))
    respx.get("https://registry.npmjs.org/jquery").respond(json=load("npm_jquery.json"))
    respx.get(url__startswith="https://api.first.org/").mock(side_effect=httpx.ConnectError("x"))
    respx.get(url__startswith="https://www.cisa.gov/").mock(side_effect=httpx.ConnectError("x"))
    report = run(lookup.libraries(client, [("jquery", "1.12.4")], {}, ["jquery"]))
    assert any("OSV" in note for note in report.notes)
    assert report.info_by_name["jquery"].latest == "4.1.0"


@respx.mock
def test_retirejs_is_the_offline_fallback_when_no_source_answers(client):
    respx.post("https://api.osv.dev/v1/querybatch").mock(side_effect=httpx.ConnectError("down"))
    respx.get(url__startswith="https://registry.npmjs.org/").mock(
        side_effect=httpx.ConnectError("down")
    )
    respx.get(url__startswith="https://api.first.org/").mock(side_effect=httpx.ConnectError("x"))
    respx.get(url__startswith="https://www.cisa.gov/").mock(side_effect=httpx.ConnectError("x"))
    report = run(lookup.libraries(client, [("jquery", "1.8.3"), ("alpinejs", "3.0.0")], {}, []))
    jquery = report.libraries[("jquery", "1.8.3")]
    assert jquery.checked == "offline"
    cves = {c for v in jquery.vulns for c in v.cves}
    assert {"CVE-2012-6708", "CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11023"} <= cves
    assert "CVE-2020-11022" not in cves  # RetireJS starts that range at 1.12.0
    assert all(v.sources == ["RetireJS (offline)"] for v in jquery.vulns)
    assert report.libraries[("alpinejs", "3.0.0")].checked is None  # RetireJS has no data
    assert any("RetireJS data bundled with ProbeGoblin" in n for n in report.notes)
    assert "No CVE check for alpinejs: no source could be reached" in report.notes


@respx.mock
def test_osv_answering_marks_versions_checked_online(client):
    respx.post("https://api.osv.dev/v1/querybatch").respond(json={"results": [{}]})
    report = run(lookup.libraries(client, [("jquery", "1.8.3")], {}, []))
    lib = report.libraries[("jquery", "1.8.3")]
    assert lib.checked == "online" and lib.vulns == []


# Latest versions: where each comes from


def npm_doc(latest, releases, deprecated=""):
    return {
        "dist-tags": {"latest": latest},
        "versions": {r: ({"deprecated": deprecated} if r == latest else {}) for r in releases},
        "time": {r: "2020-01-02T00:00:00Z" for r in releases},
    }


@respx.mock
def test_npm_prerelease_tagged_latest_gives_the_highest_stable(client):
    respx.get("https://registry.npmjs.org/pickadate").respond(
        json=npm_doc("5.0.0-alpha.3", ["3.6.3", "3.6.4", "5.0.0-alpha.3"])
    )
    info = run(npm_registry.info(client, "pickadate", "3.6.3"))
    assert info.latest == "3.6.4" and info.source == "npm"


@respx.mock
def test_npm_deprecation_is_kept(client):
    from probegoblin.intelligence import latest

    respx.get("https://registry.npmjs.org/popper.js").respond(
        json=npm_doc("1.16.1", ["1.16.0", "1.16.1"], deprecated="use @popperjs/core")
    )
    respx.get("https://registry.npmjs.org/@popperjs/core").respond(
        json=npm_doc("2.11.8", ["2.11.8"])
    )
    info = run(latest.info(client, "popper.js", "1.16.1"))
    assert info.latest == "1.16.1" and info.deprecated == "use @popperjs/core"
    assert (info.successor, info.successor_latest) == ("@popperjs/core", "2.11.8")


@respx.mock
def test_github_release_is_latest_for_a_project_not_on_npm(client):
    from probegoblin.intelligence import latest

    respx.get("https://api.github.com/repos/prototypejs/prototype/releases/latest").respond(
        json={"tag_name": "v1.7.3", "published_at": "2015-09-22T00:00:00Z", "prerelease": False}
    )
    info = run(latest.info(client, "prototypejs", "1.6.0"))
    assert (info.latest, info.latest_date) == ("1.7.3", "2015-09-22")
    assert info.source == "GitHub prototypejs/prototype"


@respx.mock
def test_github_tags_when_there_is_no_release(client):
    from probegoblin.intelligence import latest

    respx.get("https://api.github.com/repos/mootools/mootools-core/releases/latest").respond(404)
    respx.get(url__startswith="https://api.github.com/repos/mootools/mootools-core/tags").respond(
        json=[{"name": "1.6.0"}, {"name": "1.5.2"}, {"name": "2.0.0-rc1"}, {"name": "nightly"}]
    )
    info = run(latest.info(client, "mootools", "1.4.5"))
    assert info.latest == "1.6.0" and info.latest_date is None


@respx.mock
def test_a_moved_repository_gives_unknown_never_a_guess(client):
    from probegoblin.intelligence import latest

    respx.get(url__startswith="https://api.github.com/repos/").respond(404)
    info = run(latest.info(client, "mootools", "1.4.5"))
    assert info.latest is None and info.source == "GitHub mootools/mootools-core"


def test_fixed_release_is_shown_as_or_later(client):
    from probegoblin.intelligence import latest

    info = run(latest.info(client, "xlsx", "0.18.5"))
    assert info.latest == "0.20.3" and info.at_least
    assert info.source.startswith("https://cdn.sheetjs.com/, checked ")


def test_latest_sources_entries_are_well_formed():
    from probegoblin.intelligence import latest

    kinds = {"npm", "github", "at_least", "successor", "none"}
    for package, entry in latest.sources().items():
        # One place latest comes from, or a download page alone (latest then comes from npm).
        assert len(kinds & set(entry)) == (0 if set(entry) == {"download"} else 1), package
        assert set(entry) <= kinds | {"note", "url", "checked", "download"}, package
        assert entry.get("download", "https://").startswith("https://"), package
        if "github" in entry:
            assert entry["github"].count("/") == 1, package
        if "at_least" in entry:
            assert entry.get("url") and entry.get("checked"), package


@respx.mock
def test_npm_package_too_large_falls_back_to_its_latest_release(client, monkeypatch):
    from probegoblin.intelligence import cache

    monkeypatch.setattr(cache, "MAX_BYTES", 100)
    respx.get("https://registry.npmjs.org/next").respond(
        json=npm_doc("16.5.3", ["16.5.3"] * 1) | {"padding": "x" * 500}
    )
    respx.get("https://registry.npmjs.org/next/latest").respond(json={"version": "16.5.3"})
    info = run(npm_registry.info(client, "next", "15.0.0"))
    assert info.latest == "16.5.3" and info.latest_date is None


def tag_pages(pages):
    """respx side effect serving /tags by its page parameter; a page given as an int fails."""

    def handler(request):
        page = int(request.url.params.get("page", "1"))
        body = pages[page - 1] if page <= len(pages) else []
        if isinstance(body, int):
            return httpx.Response(body)
        return httpx.Response(200, json=[{"name": name} for name in body])

    return handler


@respx.mock
def test_github_tags_on_a_later_page_are_read(client):
    from probegoblin.intelligence import latest

    respx.get("https://api.github.com/repos/mootools/mootools-core/releases/latest").respond(404)
    old = [f"9.{minor}.{patch}" for minor in range(10) for patch in range(10)]  # 100 tags
    route = respx.get(url__startswith="https://api.github.com/repos/mootools/mootools-core/tags")
    route.side_effect = tag_pages([old, ["10.6.0", "10.5.1"]])
    info = run(latest.info(client, "mootools", "9.0.0"))
    assert info.latest == "10.6.0"
    assert [c.request.url.params["page"] for c in route.calls] == ["1", "2"]


@respx.mock
def test_github_short_first_page_makes_one_request(client):
    from probegoblin.intelligence import latest

    respx.get("https://api.github.com/repos/mootools/mootools-core/releases/latest").respond(404)
    route = respx.get(url__startswith="https://api.github.com/repos/mootools/mootools-core/tags")
    route.side_effect = tag_pages([["1.6.0", "1.5.2"]])
    assert run(latest.info(client, "mootools", "1.4.5")).latest == "1.6.0"
    assert route.call_count == 1


@respx.mock
def test_github_failure_on_a_later_page_gives_unknown(client):
    from probegoblin.intelligence import latest

    respx.get("https://api.github.com/repos/mootools/mootools-core/releases/latest").respond(404)
    old = [f"9.{minor}.{patch}" for minor in range(10) for patch in range(10)]
    route = respx.get(url__startswith="https://api.github.com/repos/mootools/mootools-core/tags")
    route.side_effect = tag_pages([old, 500])
    info = run(latest.info(client, "mootools", "9.0.0"))
    assert info.latest is None and info.source == "GitHub mootools/mootools-core"
    assert "lookup failed: api.github.com returned 500" in info.note


@respx.mock
def test_github_tag_pages_stop_at_the_cap(client):
    from probegoblin.intelligence import latest

    respx.get("https://api.github.com/repos/mootools/mootools-core/releases/latest").respond(404)
    full = [f"1.0.{n}" for n in range(100)]
    route = respx.get(url__startswith="https://api.github.com/repos/mootools/mootools-core/tags")
    route.side_effect = tag_pages([full] * 40)
    assert run(latest.info(client, "mootools", "1.0.0")).latest == "1.0.99"
    assert route.call_count == latest.MAX_TAG_PAGES


@pytest.mark.parametrize(
    ("package", "page"),
    [
        ("bootbox", "https://www.npmjs.com/package/bootbox"),
        ("jquery", "https://jquery.com/download/"),  # its own download page
        ("@popperjs/core", "https://www.npmjs.com/package/@popperjs/core"),
        ("popper.js", "https://www.npmjs.com/package/@popperjs/core"),  # what replaced it
        ("ckeditor", "https://ckeditor.com/ckeditor-4/download/"),  # before the renamed package
        ("ExtJS", "https://www.npmjs.com/package/@sencha/ext"),  # renamed
        ("mootools", "https://github.com/mootools/mootools-core/tags"),
        ("xlsx", "https://cdn.sheetjs.com/"),
        ("pendo", None),
        (None, None),
    ],
)
def test_download_page(package, page):
    from probegoblin.intelligence import latest

    assert latest.download_page(package) == page


def test_download_page_follows_what_the_lookup_found():
    from probegoblin.intelligence import latest
    from probegoblin.intelligence.npm_registry import PackageInfo

    # A project that only tags has an empty releases page on GitHub.
    released = PackageInfo("1.3.0", "2016-10-04", None, source="GitHub matthieua/WOW")
    tagged = PackageInfo("1.3.0", None, None, source="GitHub matthieua/WOW")
    assert latest.download_page("wowjs", released) == "https://github.com/matthieua/WOW/releases"
    assert latest.download_page("wowjs", tagged) == "https://github.com/matthieua/WOW/tags"
    # Deprecated with nothing to replace it: no link, even with a download page.
    gone = PackageInfo("1.8.3", "2022-04-07", None, deprecated="support has ended")
    assert latest.download_page("angular", gone) is None
    assert latest.download_page("some-package", gone) is None
    # Deprecated and replaced: the successor.
    assert latest.download_page("popper.js", gone).endswith("/package/@popperjs/core")


@respx.mock
def test_a_download_key_does_not_change_where_latest_comes_from(client):
    from probegoblin.intelligence import latest

    respx.get("https://registry.npmjs.org/jquery").respond(json=load("npm_jquery.json"))
    assert latest.sources()["jquery"] == {"download": "https://jquery.com/download/"}
    found = run(latest.info(client, "jquery", "3.4.1"))
    plain = run(npm_registry.info(client, "jquery", "3.4.1"))
    assert found == plain and found.source == "npm" and found.latest
