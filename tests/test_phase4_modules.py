from __future__ import annotations

import http.server
import io
import json
import threading

import httpx
import pytest
import respx
from rich.console import Console

from probegoblin.core import browser, jsruntime
from probegoblin.core.browser import BrowserData, BrowserPage, FrameResult, Script, to_set_cookie
from probegoblin.core.config import Settings
from probegoblin.core.context import Technology
from probegoblin.core.models import Finding, ModuleResult, Status, TargetResult
from probegoblin.core.update import OWN_FILES, Updater
from probegoblin.intelligence.latest import download_page
from probegoblin.intelligence.npm_registry import PackageInfo
from probegoblin.modules import _retire
from probegoblin.modules.clickjack import ClickjackGoblin
from probegoblin.modules.javascript import JSGoblin, _upgrade
from probegoblin.modules.technology import TechnologyGoblin
from probegoblin.output import estate, export
from probegoblin.output.terminal import Renderer
from tests.conftest import FIXTURES, RELOADED, TARGET, fast_settings, make_ctx, make_page, run

INTEL = FIXTURES / "intel"
JS = FIXTURES / "js"


def load(name):
    return json.loads((INTEL / name).read_text())


def titles(result, *statuses):
    return {f.title for f in result.findings if f.status in statuses}


def grouped(result):
    """The one finding that lists every outdated, end of life or vulnerable library."""
    return next(f for f in result.findings if f.title == "Outdated JavaScript libraries")


# Runtime expressions


def test_bundled_library_list():
    libs = jsruntime.libraries()
    assert len(libs) >= 150
    names = {lib.name for lib in libs}
    for required in (
        "jQuery",
        "jQuery UI",
        "Bootstrap",
        "React",
        "Angular",
        "AngularJS",
        "Vue.js",
        "Lodash",
        "Underscore.js",
        "Moment.js",
        "Axios",
        "Handlebars",
        "Backbone.js",
        "Knockout.js",
        "Modernizr",
        "DataTables",
        "Chart.js",
        "Three.js",
        "D3.js",
        "Socket.IO",
        "Next.js",
        "Nuxt.js",
    ):
        assert required in names, required
    assert sum(1 for lib in libs if lib.verified) >= 120


@pytest.mark.parametrize("bad", ["alert(1)", "a.b()", "x = 1", "fetch('/')", "a;b", "a.b`x`"])
def test_expressions_must_be_property_reads(bad):
    with pytest.raises(jsruntime.ExpressionError):
        jsruntime.parse_expression(bad)


def test_expression_forms():
    assert jsruntime.parse_expression("window['__core-js_shared__']?.versions?.[0]?.version") == [
        {"path": ["__core-js_shared__", "versions", 0, "version"]}
    ]
    angular = jsruntime.parse_expression(
        "document.querySelector('[ng-version]')?.getAttribute('ng-version')"
    )
    assert angular == [{"selector": "[ng-version]", "attribute": "ng-version"}]


def test_normalise_template_and_strip():
    libs = {lib.name: lib for lib in jsruntime.libraries()}
    assert libs["Three.js"].normalise("149") == "0.149.0"
    assert libs["ReactDOM"].normalise("18.3.1-next-f1338f8080-20240426") == "18.3.1"


# RetireJS static detection


def test_retire_cdn_url_banner_and_filename():
    hits = _retire.scan_url("https://code.jquery.com/1.12.4/jquery.min.js")
    assert any(h.npm == "jquery" and h.version == "1.12.4" and h.method == "CDN URL" for h in hits)
    named = _retire.scan_url("https://app.example.com/js/jquery-1.12.4.min.js")
    assert any(h.method == "filename" for h in named)
    text = (JS / "fake_jquery.js").read_text()
    banner = _retire.scan_content("https://app.example.com/a.js", text)
    assert any(h.version == "1.12.4" and h.method == "version banner" for h in banner)


def test_retire_scans_past_the_first_400kb():
    filler = "var a=1;" * 100_000  # 800 KB of bundle before the library
    hits = _retire.scan_content(f"{TARGET}vendor.js", filler + "/*! jQuery v3.5.1 | (c) JS */")
    assert any(h.npm == "jquery" and h.version == "3.5.1" for h in hits)


# JSGoblin


def intel_routes():
    respx.post("https://api.osv.dev/v1/querybatch").respond(
        json={"results": [{"vulns": [{"id": "GHSA-gxr4-xjj5-5px2"}]}, {}]}
    )
    respx.get("https://api.osv.dev/v1/vulns/GHSA-gxr4-xjj5-5px2").respond(
        json=load("osv_GHSA-gxr4-xjj5-5px2.json")
    )
    respx.get("https://registry.npmjs.org/jquery").respond(json=load("npm_jquery.json"))
    respx.get(url__startswith="https://registry.npmjs.org/").respond(
        json={"dist-tags": {"latest": "4.17.21"}, "time": {"4.17.21": "2021-02-20T00:00:00Z"}}
    )
    respx.get("https://endoflife.date/api/v1/products/jquery").respond(json=load("eol_jquery.json"))
    respx.get(url__startswith="https://api.first.org/").respond(json=load("epss.json"))
    respx.get(url__startswith="https://www.cisa.gov/").respond(json=load("kev.json"))


def browser_data(lodash="4.17.15"):
    return BrowserData(
        pages=[
            BrowserPage(
                url=TARGET,
                final_url=TARGET,
                status=200,
                runtime={
                    "jQuery": {"version": "1.12.4", "expression": "jQuery.fn.jquery"},
                    "Lodash": {"version": lodash, "expression": "_.VERSION"},
                    "Select2": {"version": None, "expression": None},
                },
            )
        ]
    )


@respx.mock
def test_jsgoblin_runtime_static_and_intel():
    intel_routes()
    jquery_js = make_page(
        f"{TARGET}static/jquery-1.12.4.min.js",
        headers=[("Content-Type", "application/javascript")],
        body=(JS / "fake_jquery.js").read_text(),
        source="js",
    )
    ctx = make_ctx([make_page(TARGET, source="landing"), jquery_js])
    ctx.store.js = [jquery_js]
    respx.get(f"{TARGET}static/jquery-1.12.4.min.js").respond(
        200,
        text=(JS / "fake_jquery.js").read_text(),
        headers={"Content-Type": "application/javascript"},
    )
    ctx.browser = browser_data()
    RELOADED.append(browser_data())  # the second visit sees the same
    result = run(JSGoblin().run(ctx))
    table = {row[0]: row for row in result.tables[0].rows}
    assert table["jQuery"][1] == "1.12.4"
    assert table["jQuery"][2] == "runtime, version banner"
    assert table["jQuery"][4].startswith("EOL")
    assert "Outdated" in table["jQuery"][6] and "Known vulnerability" in table["jQuery"][6]
    assert table["Lodash"][2] == "runtime"
    assert table["Select2"][1] == "Unknown"
    assert "Unconfirmed" not in table["jQuery"][6]
    issue = grouped(result)
    assert issue.status == Status.MEDIUM
    assert "CVE-2020-11022" in issue.observed and "fixed in 3.5.0" in issue.observed
    # A report entry: no detection or confirmation detail, which the libraries table keeps.
    assert "Confirmed" not in issue.observed and "Detected by" not in issue.observed
    assert issue.observed.splitlines()[0] == (
        "jQuery 1.12.4 in /static/jquery-1.12.4.min.js (latest 4.1.0, fixed in 3.5.0, end of life)"
    )
    # One reproduce step per library: the file grep when there is a file.
    assert issue.reproduce[0].startswith(
        f"curl -s '{TARGET}static/jquery-1.12.4.min.js' | grep -oF"
    )
    cves = next(t for t in result.tables if t.title == "JavaScript library CVEs")
    row = next(r for r in cves.rows if r[2] == "CVE-2020-11022")
    assert row[:2] == ["jQuery", "1.12.4"] and row[7] == "0.992"
    unknown = [f for f in result.findings if f.title == "Select2: version unknown"][0]
    assert "CVE check not possible: version unknown" in unknown.why_it_matters


@respx.mock
def test_unconfirmed_library_is_a_manual_check():
    intel_routes()
    body = (JS / "fake_jquery.js").read_text()
    jquery_js = make_page(
        f"{TARGET}static/app.js",
        headers=[("Content-Type", "application/javascript")],
        body=body,
        source="js",
    )
    ctx = make_ctx([make_page(TARGET, source="landing"), jquery_js])
    ctx.store.js = [jquery_js]
    # Served differently the second time: no jQuery banner any more.
    respx.get(f"{TARGET}static/app.js").respond(
        200, text="var a=1;", headers={"Content-Type": "application/javascript"}
    )
    ctx.browser = browser_data()
    RELOADED.append(BrowserData(pages=[BrowserPage(url=TARGET, final_url=TARGET, runtime={})]))
    result = run(JSGoblin().run(ctx))
    table = {row[0]: row for row in result.tables[0].rows}
    assert "Unconfirmed" in table["jQuery"][6]
    issue = [f for f in result.findings if f.title == "jQuery 1.12.4 has known vulnerabilities"][0]
    assert issue.status == Status.MANUAL_CHECK
    assert "Unconfirmed: the detection could not be reproduced" in issue.observed
    assert f"Not confirmed: Version banner not found again in {TARGET}static/app.js" in (
        issue.observed
    )
    assert "Not confirmed: Runtime: jQuery not found on a second visit" in issue.observed
    assert "Not raised at MEDIUM" in issue.why_it_matters
    assert issue.manual_steps[0].startswith("Confirm the version")
    # The command shows exactly what matched the first time.
    assert "| grep -oF '/*! jQuery v1.12.4" in issue.reproduce[-1]


@respx.mock
def test_runtime_version_changing_on_a_second_visit_is_unconfirmed():
    intel_routes()
    ctx = make_ctx([make_page(TARGET, source="landing")])
    ctx.browser = browser_data()
    RELOADED.append(browser_data(lodash="1.13.6"))
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0] == "Lodash"][0]
    assert "Unconfirmed" in row[6]
    found = grouped(result)  # outdated only, so it stays INFO and folds into the group
    assert "Lodash 4.17.15 in / (latest 4.17.21, no known CVEs, version unconfirmed)" in (
        found.observed
    )
    assert any("typeof _.runInContext should not be 'undefined'" in r for r in found.reproduce)


@respx.mock
def test_url_path_version_gives_way_to_the_file_banner():
    intel_routes()
    url = f"{TARGET}static/3.1.0/lodash.min.js"
    body = "/**\n * @license\n * Lodash <https://lodash.com/>\n */\n;(function() {\n"
    body += "  var undefined;\n  var VERSION = '4.17.21';\n})();"
    page = make_page(
        url, headers=[("Content-Type", "application/javascript")], body=body, source="js"
    )
    ctx = make_ctx([make_page(TARGET, source="landing"), page])
    ctx.store.js = [page]
    respx.get(url).respond(200, text=body, headers={"Content-Type": "application/javascript"})
    result = run(JSGoblin().run(ctx))
    rows = [r for r in result.tables[0].rows if r[0].lower() == "lodash"]
    assert [r[1] for r in rows] == ["4.17.21"]  # not 3.1.0 from the folder name


@respx.mock
def test_url_only_version_is_unconfirmed():
    intel_routes()
    url = f"{TARGET}static/3.1.0/lodash.min.js"
    page = make_page(
        url, headers=[("Content-Type", "application/javascript")], body="var a;", source="js"
    )
    ctx = make_ctx([make_page(TARGET, source="landing"), page])
    ctx.store.js = [page]
    respx.get(url).respond(200, text="var a;", headers={"Content-Type": "application/javascript"})
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0].lower() == "lodash"][0]
    assert row[1] == "3.1.0" and "Unconfirmed" in row[6]
    found = grouped(result)
    assert "Lodash 3.1.0 in /static/3.1.0/lodash.min.js (" in found.observed
    assert "version unconfirmed" in found.observed


def test_retire_ignores_a_banner_paired_with_the_next_modules_version():
    bundle = (
        "/** @license Lodash <https://lodash.com/> */ /***/ }),\n"
        '/***/ "./src/x.js": function(){ var VERSION = "2.2.0"; }'
    )
    assert not [h for h in _retire.scan_content("x.js", bundle) if h.npm == "lodash"]


@respx.mock
def test_lookups_down_use_retirejs_and_never_claim_a_clean_result():
    respx.post("https://api.osv.dev/v1/querybatch").mock(side_effect=httpx.ConnectError("down"))
    respx.get(url__startswith="https://registry.npmjs.org/").mock(
        side_effect=httpx.ConnectError("down")
    )
    respx.get(url__startswith="https://endoflife.date/").mock(side_effect=httpx.ConnectError("x"))
    respx.get(url__startswith="https://api.first.org/").mock(side_effect=httpx.ConnectError("x"))
    respx.get(url__startswith="https://www.cisa.gov/").mock(side_effect=httpx.ConnectError("x"))
    ctx = make_ctx([make_page(TARGET, source="landing")])
    page = BrowserPage(
        url=TARGET,
        final_url=TARGET,
        runtime={
            "jQuery": {"version": "1.8.3", "expression": "jQuery.fn.jquery"},
            "Alpine.js": {"version": "3.0.0", "expression": "Alpine.version"},
        },
    )
    ctx.browser = BrowserData(pages=[page])
    RELOADED.append(BrowserData(pages=[page]))
    result = run(JSGoblin().run(ctx))
    table = {row[0]: row for row in result.tables[0].rows}
    assert table["jQuery"][5].startswith("7: ") and table["jQuery"][5].endswith(
        "(RetireJS offline)"
    )
    issue = grouped(result)
    assert issue.status == Status.MEDIUM
    cves = next(t for t in result.tables if t.title == "JavaScript library CVEs")
    assert all(r[-1] == "RetireJS (offline)" for r in cves.rows)
    assert "and 4 more (see the JavaScript library CVEs table)" in issue.observed
    assert issue.markdown.splitlines()[2] == (
        "| jQuery | 1.8.3 | Unknown | CVE-2012-6708, CVE-2015-9251, CVE-2019-11358, "
        "CVE-2020-11023, CVE-2020-7656, 2 advisories without a CVE |"
    )
    assert "bundled with ProbeGoblin" in issue.why_it_matters
    assert all("retirejs:" not in ref for ref in issue.references)
    # No source knows Alpine.js: never "0" or "no known vulnerability matched".
    assert table["Alpine.js"][5] == "? (lookup failed)"
    assert "CVEs not checked" in table["Alpine.js"][6]
    alpine = [f for f in result.findings if f.title == "Alpine.js 3.0.0"][0]
    assert alpine.status == Status.NOT_ASSESSED
    assert "not checked" in alpine.observed
    lookups = [f for f in result.findings if f.title == "Vulnerability lookups"]
    assert len(lookups) == 1  # one finding, a line per source
    assert lookups[0].observed.count("\n") >= 2


@respx.mock
def test_outdated_libraries_are_one_finding_at_the_worst_level():
    intel_routes()
    page = BrowserPage(
        url=TARGET,
        final_url=TARGET,
        runtime={
            "jQuery": {"version": "1.12.4", "expression": "jQuery.fn.jquery"},
            "Lodash": {"version": "4.17.15", "expression": "_.VERSION"},
        },
    )
    ctx = make_ctx([make_page(TARGET, source="landing")])
    ctx.browser = BrowserData(pages=[page])
    RELOADED.append(BrowserData(pages=[page]))
    result = run(JSGoblin().run(ctx))
    found = grouped(result)
    assert found.status == Status.MEDIUM  # jQuery's CVEs; Lodash alone would be INFO
    blocks = [line for line in found.observed.splitlines() if not line.startswith("  ")]
    assert blocks == [
        "jQuery 1.12.4 in / (latest 4.1.0, fixed in 3.5.0, end of life)",
        "Lodash 4.17.15 in / (latest 4.17.21, no known CVEs)",
    ]
    assert "CVE-2020-11022" in found.observed
    assert found.remediation.splitlines() == [
        "jQuery: upgrade to 3.5.0 or later (latest 4.1.0): https://jquery.com/download/",
        "Lodash: plan an upgrade to 4.17.21: https://lodash.com/",
    ]
    assert not [f for f in result.findings if " is outdated" in f.title]
    # The same libraries as a Markdown table, for pasting into a report.
    md = found.markdown.splitlines()
    assert md == [
        "| Library | Installed version | Latest version | CVEs |",
        "| --- | --- | --- | --- |",
        "| jQuery | 1.12.4 | Unsupported (latest 4.1.0) | CVE-2020-11022 |",
        "| Lodash | 4.17.15 | 4.17.21 | None known |",
    ]
    page = export.to_html(
        [TargetResult(target=TARGET, host="app.example.com", modules=[result])],
        Settings(),
        lambda v: v or "",
    )
    assert "<dt>Markdown</dt>" in page and "Copy as Markdown" in page


@respx.mock
def test_two_copies_of_one_library_are_one_row_saying_where_each_lives():
    intel_routes()
    respx.post("https://api.osv.dev/v1/querybatch").respond(
        json={"results": [{"vulns": [{"id": "GHSA-gxr4-xjj5-5px2"}]}] * 2}
    )
    bundle = "/*! jQuery v3.3.1 | (c) JS Foundation */ var app = 1;"
    app = make_page(
        f"{TARGET}js/app.js",
        headers=[("Content-Type", "application/javascript")],
        body=bundle,
        source="js",
    )
    respx.get(f"{TARGET}js/app.js").respond(
        200, text=bundle, headers={"Content-Type": "application/javascript"}
    )
    page = BrowserPage(
        url=TARGET,
        final_url=TARGET,
        runtime={"jQuery": {"version": "3.7.1", "expression": "jQuery.fn.jquery"}},
    )
    ctx = make_ctx([make_page(TARGET, source="landing"), app])
    ctx.store.js = [app]
    ctx.browser = BrowserData(pages=[page])
    RELOADED.append(BrowserData(pages=[page]))
    result = run(JSGoblin().run(ctx))
    found = grouped(result)
    heads = [line for line in found.observed.splitlines() if not line.startswith("  ")]
    assert "jQuery 3.3.1 in /js/app.js (" in heads[0] and "global copy is 3.7.1" in heads[0]
    assert "jQuery 3.7.1 in / (" in heads[1] and "global copy" in heads[1]
    row = found.markdown.splitlines()[2]
    assert row.startswith("| jQuery | 3.3.1 (/js/app.js), 3.7.1 (global) | 4.1.0 | ")
    assert "3.3.1: CVE-2020-11022" in row and "3.7.1: None known" in row
    assert len(found.markdown.splitlines()) == 3  # one row for the library


@respx.mock
def test_outdated_bundled_copy_names_the_current_global_one():
    intel_routes()
    bundle = "/*! jQuery v3.3.1 | (c) JS Foundation */ var app = 1;"
    app = make_page(
        f"{TARGET}js/app.js",
        headers=[("Content-Type", "application/javascript")],
        body=bundle,
        source="js",
    )
    respx.get(f"{TARGET}js/app.js").respond(
        200, text=bundle, headers={"Content-Type": "application/javascript"}
    )
    page = BrowserPage(
        url=TARGET,
        final_url=TARGET,
        runtime={"jQuery": {"version": "4.1.0", "expression": "jQuery.fn.jquery"}},
    )
    ctx = make_ctx([make_page(TARGET, source="landing"), app])
    ctx.store.js = [app]
    ctx.browser = BrowserData(pages=[page])
    RELOADED.append(BrowserData(pages=[page]))
    found = grouped(run(JSGoblin().run(ctx)))
    assert "also loaded: 4.1.0 (global, current)" in found.observed
    assert "| jQuery | 3.3.1 (/js/app.js), 4.1.0 (global, current) | 4.1.0 |" in found.markdown


@respx.mock
def test_version_only_in_the_file_name_is_shown_but_unconfirmed():
    intel_routes()
    plain = make_page(
        f"{TARGET}js/jquery-1.12.4.min.js",
        headers=[("Content-Type", "application/javascript")],
        body="var x = 1;",
        source="js",
    )
    respx.get(f"{TARGET}js/jquery-1.12.4.min.js").respond(200, text="var x = 1;")
    ctx = make_ctx([make_page(TARGET, source="landing"), plain])
    ctx.store.js = [plain]
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0] == "jQuery"][0]
    assert row[1] == "1.12.4"
    # Never rated on the name alone: what it would mean is left to a manual check.
    assert not titles(result, Status.CRITICAL, Status.HIGH, Status.MEDIUM, Status.LOW)
    assert "jQuery: version unknown" not in titles(result, Status.OBSERVATION)
    checks = [f for f in result.findings if f.status == Status.MANUAL_CHECK]
    assert any("only in the file's name" in (f.observed or "") for f in checks)


@respx.mock
def test_libraries_without_a_version_are_one_finding_and_the_file_name_counts():
    intel_routes()
    body = (
        f'<script src="{TARGET}js/slick-1.8.1.min.js"></script>'
        f'<script src="{TARGET}js/select2.min.js"></script>'
        f'<script src="{TARGET}js/moment.min.js"></script>'
        f'<script src="{TARGET}js/imagesloaded.pkgd.min.js"></script>'
    )
    respx.get(url__startswith=f"{TARGET}js/").respond(
        200, headers={"Content-Type": "application/javascript"}, text="var x = 1;"
    )
    ctx = make_ctx([make_page(TARGET, body=body, source="landing")])
    result = run(JSGoblin().run(ctx))
    rows = {r[0]: r[1] for r in result.tables[0].rows}
    assert rows["Slick"] == "1.8.1"
    unknown = [name for name, version in rows.items() if version == "Unknown"]
    assert len(unknown) > 1
    (found,) = [f for f in result.findings if "no version found" in f.title]
    assert found.status == Status.OBSERVATION and "Slick" not in found.observed
    assert all(f"{name} in " in found.observed for name in unknown)
    assert not any(f.title.endswith(": version unknown") for f in result.findings)


def test_jsgoblin_without_browser_reports_runtime_not_assessed():
    ctx = make_ctx([make_page(TARGET, source="landing")])
    ctx.browser_reason = "Chromium not installed (probegoblin setup)"
    result = run(JSGoblin().run(ctx))
    na = [f for f in result.findings if f.title == "Runtime library detection"]
    assert na and "Chromium not installed" in na[0].observed


@respx.mock
def test_jsgoblin_reads_license_files_and_reports_unscanned_scripts():
    intel_routes()
    ctx = make_ctx([make_page(TARGET, source="landing")], settings=fast_settings(max_js_files=2))
    ctx.store.js_licenses = [
        make_page(
            f"{TARGET}js/main.js.LICENSE.txt",
            headers=[("Content-Type", "text/plain")],
            body="/*! jQuery v3.5.1 | (c) JS Foundation */",
        )
    ]
    ctx.store.js_wanted, ctx.store.js_done = 5, True
    ctx.store.js_failed = [f"{TARGET}js/a.js (403)"]
    respx.get(f"{TARGET}js/main.js.LICENSE.txt").respond(
        200, text="/*! jQuery v3.5.1 | (c) JS Foundation */", headers={"Content-Type": "text/plain"}
    )
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0] == "jQuery"][0]
    assert row[1] == "3.5.1" and row[7].endswith("main.js.LICENSE.txt")
    assert "Unconfirmed" not in row[6]
    gap = [f for f in result.findings if f.title == "Some JavaScript files not scanned"][0]
    assert gap.status == Status.NOT_ASSESSED
    assert gap.observed.splitlines() == [
        "3 of 5 same-host scripts not fetched (max_js_files is 2 in the config file)",
        f"1 same-host script failed: {TARGET}js/a.js (403)",
    ]


def test_dangling_third_party_scripts():
    from probegoblin.core import dnscheck
    from tests.conftest import FAKE_DNS

    body = (
        '<script src="https://cdn.gone-vendor.com/w.js"></script>'
        '<script src="https://old.example.org/a.js"></script>'
        '<script src="https://cdn.example.net/ok.js"></script>'
    )
    ctx = make_ctx([make_page(TARGET, body=body, source="landing")])
    ctx.store.third_party_scripts = [
        (TARGET, "https://cdn.gone-vendor.com/w.js"),
        (TARGET, "https://old.example.org/a.js"),
        (TARGET, "https://cdn.example.net/ok.js"),
    ]
    FAKE_DNS["cdn.gone-vendor.com"] = dnscheck.Lookup(
        "cdn.gone-vendor.com", "unregistered", "NXDOMAIN", "gone-vendor.com"
    )
    FAKE_DNS["old.example.org"] = dnscheck.Lookup("old.example.org", "missing_host", "NXDOMAIN")
    result = run(JSGoblin().run(ctx))
    high = [f for f in result.findings if f.title == "Script loaded from an unregistered domain"]
    assert len(high) == 1 and high[0].status == Status.HIGH
    assert "gone-vendor.com is not registered" in high[0].observed
    assert "whois gone-vendor.com" in high[0].reproduce
    info = [f for f in result.findings if f.title == "Script host does not resolve"]
    assert len(info) == 1 and info[0].status == Status.INFO


def test_dns_walks_up_to_the_registrable_domain():
    import dns.resolver

    from probegoblin.core import dnscheck

    class Resolver:
        lifetime = 0
        existing = {"com", "example.com"}

        async def resolve(self, name, rdtype, raise_on_no_answer=True):
            if name in self.existing:
                return type("A", (), {"rrset": object()})()
            raise dns.resolver.NXDOMAIN(qnames=[dns.name.from_text(name)], responses={})

    gone = run(dnscheck.lookup("cdn.gone-vendor.com", Resolver()))
    assert (gone.state, gone.domain) == ("unregistered", "gone-vendor.com")
    missing = run(dnscheck.lookup("old.example.com", Resolver()))
    assert missing.state == "missing_host"
    uk = Resolver()
    uk.existing = {"uk", "co.uk"}
    assert run(dnscheck.lookup("x.shop.co.uk", uk)).domain == "shop.co.uk"


def test_sri_missing_on_third_party_scripts():
    body = (
        '<script src="https://cdn.example.net/a.js"></script>'
        '<script src="https://cdn.example.net/b.js" integrity="sha384-x"></script>'
        '<script src="/local.js"></script>'
    )
    ctx = make_ctx([make_page(TARGET, body=body, source="landing")])
    findings = JSGoblin()._sri(ctx)
    assert findings and findings[0].observed == "https://cdn.example.net/a.js"


# Cookies and frames from the browser


def test_browser_cookie_samesite_lax_is_not_trusted():
    cookie = to_set_cookie(
        {"name": "t", "value": "abc", "domain": "app.example.com", "path": "/", "sameSite": "Lax"},
        TARGET,
    )
    assert cookie.samesite is None and cookie.from_browser
    strict = to_set_cookie({"name": "t", "domain": "a", "sameSite": "Strict"}, TARGET)
    assert strict.samesite == "Strict"


def test_clickjack_uses_frame_results():
    ctx = make_ctx([make_page(TARGET, source="landing")])
    ctx.browser = BrowserData(
        frames=[FrameResult(TARGET, "framed", "page rendered inside the frame")]
    )
    result = run(ClickjackGoblin().run(ctx))
    # One finding: the headers allow framing, and Chromium did frame it.
    assert titles(result, Status.LOW) == {"Page can be framed (no clickjacking protection)"}
    (finding,) = [f for f in result.findings if f.status == Status.LOW]
    assert f"Confirmed in Chromium, loaded in an iframe: {TARGET}" in finding.observed
    assert len(finding.manual_steps) == 1  # opening the PoC is already done


def test_framing_against_the_headers_is_still_its_own_finding():
    page = make_page(TARGET, headers=[("X-Frame-Options", "DENY")], source="landing")
    ctx = make_ctx([page])
    ctx.browser = BrowserData(frames=[FrameResult(TARGET, "framed", "page rendered")])
    result = run(ClickjackGoblin().run(ctx))
    assert titles(result, Status.LOW) == {"Framing confirmed in Chromium"}


# TechnologyGoblin and NVD


def tech_ctx():
    landing = make_page(TARGET, headers=[("Server", "nginx/1.18.0")], source="landing")
    return make_ctx([landing])


def test_nvd_not_assessed_without_key(monkeypatch):
    from probegoblin.modules import technology

    monkeypatch.setattr(technology, "find_tool", lambda name: None)
    result = run(TechnologyGoblin().run(tech_ctx()))
    na = [f for f in result.findings if f.title == "CVE lookup for server-side versions"]
    assert na and "NVD_API_KEY not set" in na[0].observed


@respx.mock
def test_nvd_results_are_labelled_unconfirmed(monkeypatch):
    from probegoblin.modules import technology

    monkeypatch.setattr(technology, "find_tool", lambda name: None)
    monkeypatch.setenv("NVD_API_KEY", "test-key")
    route = respx.get(url__startswith="https://services.nvd.nist.gov/").respond(
        json=load("nvd_nginx.json")
    )
    result = run(TechnologyGoblin().run(tech_ctx()))
    hit = [f for f in result.findings if f.title.startswith("Nginx 1.18.0:")][0]
    assert hit.status == Status.MANUAL_CHECK
    assert "Version-based, unconfirmed, distro backports possible" in hit.why_it_matters
    assert route.calls.last.request.headers["apikey"] == "test-key"


def test_js_and_dom_fingerprints_from_browser(monkeypatch):
    from probegoblin.modules import technology

    monkeypatch.setattr(technology, "find_tool", lambda name: None)
    ctx = make_ctx([make_page(TARGET, source="landing")])
    ctx.browser = BrowserData(
        pages=[BrowserPage(url=TARGET, js_properties={"jQuery.fn.jquery": "3.6.0"})]
    )
    run(TechnologyGoblin().run(ctx))
    assert any(t.name == "jQuery" and t.version == "3.6.0" for t in ctx.tech)


# update


def updater(tmp_path, transport):
    return Updater(client=httpx.Client(transport=transport), root=tmp_path / "data")


def test_update_replaces_only_valid_files(tmp_path):
    good_retire = (
        FIXTURES.parent.parent / "probegoblin/data/retirejs/jsrepository.json"
    ).read_text()

    def handler(request):
        url = str(request.url)
        if url.endswith("jsrepository.json"):
            return httpx.Response(200, text=good_retire)
        if "webappanalyzer" in url:
            return httpx.Response(200, text="not json")
        return httpx.Response(404)

    results = updater(tmp_path, httpx.MockTransport(handler)).run()
    by_name = {r.name: r for r in results}
    assert by_name["RetireJS repository"].ok
    assert not by_name["webappanalyzer fingerprints"].ok
    assert not (tmp_path / "data" / "webappanalyzer").exists()
    for name in OWN_FILES:
        assert not by_name[name].ok and not (tmp_path / "data" / name).exists()


def test_update_rejects_invalid_runtime_file(tmp_path):
    bad = 'libraries:\n- {name: Evil, npm: x, version: ["alert(1)"]}\n'

    def handler(request):
        if str(request.url).endswith("js_runtime.yaml"):
            return httpx.Response(200, text=bad)
        return httpx.Response(500)

    result = updater(tmp_path, httpx.MockTransport(handler)).own("js_runtime.yaml")
    assert not result.ok and not (tmp_path / "data" / "js_runtime.yaml").exists()


def test_data_falls_back_to_bundled(tmp_path, monkeypatch):
    from probegoblin.core import datafiles

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert datafiles.origin("favicons.toml") == "bundled"
    (tmp_path / "probegoblin").mkdir()
    (tmp_path / "probegoblin" / "favicons.toml").write_text("[[favicon]]\nhash=1\nproduct='x'\n")
    assert datafiles.origin("favicons.toml") == "updated"


# Live browser stage (skipped without Chromium)


PAGES = {
    "/": (
        "<html><head><title>Shop</title><script src='/static/jquery-1.12.4.min.js'></script>"
        "<script src='/static/bundle.js'></script></head><body><p>Welcome</p>"
        "<script>document.cookie='tracker=abc123; path=/';</script></body></html>",
        [],
    ),
    "/login": (
        "<html><head><title>Log in</title></head><body><form><input type=password></form>"
        "</body></html>",
        [],
    ),
    "/account": (
        "<html><title>Account</title><body><p>Mine</p></body></html>",
        [("X-Frame-Options", "DENY")],
    ),
    "/underscore": (
        "<html><head><title>Underscore</title><script>"
        "window._ = {VERSION: '1.9.1', each: function () {}};</script></head><body></body></html>",
        [],
    ),
    "/reset-password": (
        "<html><head><title>Reset password</title><style>body{display:none}</style>"
        "<script>if (self === top) { document.documentElement.className = 'ok'; }"
        " else { top.location = self.location; }</script>"
        "<style>.ok body{display:block}</style></head><body><p>Reset</p></body></html>",
        [],
    ),
}


class Handler(http.server.BaseHTTPRequestHandler):
    seen_headers: list[dict] = []

    def do_GET(self):  # noqa: N802 - http.server API
        Handler.seen_headers.append({"path": self.path, **dict(self.headers)})
        path = self.path.split("?")[0]
        headers = []
        if path == "/static/jquery-1.12.4.min.js":
            body, ctype = (JS / "fake_jquery.js").read_bytes(), "application/javascript"
        elif path == "/static/bundle.js":
            body, ctype = (JS / "renamed_bundle.js").read_bytes(), "application/javascript"
        elif path in PAGES:
            text, headers = PAGES[path]
            body, ctype = text.encode(), "text/html"
        else:
            body, ctype = b"<title>Not found</title>", "text/html"
        self.send_response(200 if path in PAGES or path.startswith("/static/") else 404)
        self.send_header("Content-Type", ctype)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


needs_browser = pytest.mark.skipif(
    browser.unavailable_reason() is not None, reason="Chromium not installed"
)


@needs_browser
def test_browser_stage_live(site):
    settings = fast_settings(headers={"X-Pentest": "abc"})
    stage = browser.BrowserStage(f"{site}/", settings, frame_test=True)
    urls = [f"{site}/", f"{site}/login", f"{site}/account", f"{site}/reset-password"]
    data = run(stage.run(urls))
    runtime = data.pages[0].runtime
    assert runtime["jQuery"]["version"] == "1.12.4"
    assert runtime["Lodash"]["version"] == "4.17.15"  # renamed bundle, runtime only
    assert any(c.name == "tracker" and c.from_browser for c in data.cookies)
    outcomes = {f.url.removeprefix(site): f.outcome for f in data.frames}
    assert outcomes["/"] == "framed"
    assert outcomes["/login"] == "framed"
    assert outcomes["/account"] == "blocked"
    assert outcomes["/reset-password"] == "broke out"
    assert data.loads <= settings.browser_page_limit
    assert any(s.url.endswith("bundle.js") for s in data.scripts)
    assert all(h.get("X-Pentest") == "abc" for h in Handler.seen_headers if h["path"] == "/")


@needs_browser
def test_underscore_is_never_read_as_lodash(site):
    stage = browser.BrowserStage(f"{site}/", fast_settings(), frame_test=False)
    runtime = run(stage.run([f"{site}/underscore"])).pages[0].runtime
    assert runtime["Underscore.js"]["version"] == "1.9.1"
    assert "Lodash" not in runtime  # _.VERSION is Lodash's only when _.runInContext is there


@needs_browser
def test_browser_never_leaves_the_target(site):
    Handler.seen_headers.clear()
    settings = fast_settings()
    stage = browser.BrowserStage(f"{site}/", settings, frame_test=False)
    data = run(stage.run([f"{site}/"]))
    assert data.loads == 1
    paths = {h["path"] for h in Handler.seen_headers}
    assert paths <= {"/", "/static/jquery-1.12.4.min.js", "/static/bundle.js", "/favicon.ico"}


def test_browser_stage_needs_chromium_message(monkeypatch):
    browser.chromium_status.cache_clear()
    monkeypatch.delenv("PROBEGOBLIN_CHROMIUM", raising=False)
    monkeypatch.setattr(browser, "chromium_path", lambda: None)
    monkeypatch.setattr(
        browser.subprocess,
        "run",
        lambda *a, **k: type("R", (), {"stdout": "Install location: /nonexistent/chromium"})(),
    )
    assert browser.unavailable_reason() == "Chromium not installed (probegoblin setup)"
    browser.chromium_status.cache_clear()


def test_context_technology_type():
    assert Technology(name="x", version="1").label == "x 1"
    assert Script("u", "b", "p").url == "u"


def test_markdown_table_escapes_pipes_and_blanks_repeated_groups():
    from probegoblin.output import markdown

    out = markdown.table(["A", "B"], [["x", "1|2"], ["x", ""], ["y", "z"]], grouped=True)
    assert out.splitlines() == [
        "| A | B |",
        "| --- | --- |",
        "| x | 1\\|2 |",
        "|   | - |",
        "| y | z |",
    ]
    two = markdown.table(["Lib", "Ver", "CVE"], [["a", "1", "x"], ["a", "1", "y"]], grouped=2)
    assert two.splitlines()[-1] == "|   |   | y |"


# Libraries JSGoblin has no rule for, versioned by Wappalyzer's fingerprints


def no_advisories(latest="5.0.0"):
    respx.post("https://api.osv.dev/v1/querybatch").respond(json={"results": [{}]})
    respx.get(url__startswith="https://registry.npmjs.org/").respond(
        json={"dist-tags": {"latest": latest}, "time": {latest: "2022-02-21T00:00:00Z"}}
    )
    respx.get(url__startswith="https://endoflife.date/").respond(404)
    respx.get(url__startswith="https://api.first.org/").respond(json=load("epss.json"))
    respx.get(url__startswith="https://www.cisa.gov/").respond(json=load("kev.json"))


def script_ctx(url, body):
    page = make_page(
        url, headers=[("Content-Type", "application/javascript")], body=body, source="js"
    )
    respx.get(url).respond(200, text=body)
    ctx = make_ctx([make_page(TARGET, source="landing"), page])
    ctx.store.js = [page]
    return ctx


@respx.mock
def test_wappalyzer_url_version_is_assessed_when_the_file_holds_it():
    no_advisories()
    # The version is in the code, not in a banner the file banner check would read first.
    ctx = script_ctx(
        f"{TARGET}js/imagesloaded.min.js?ver=4.1.4",
        '!function(){var name="imagesLoaded",version="4.1.4"}();',
    )
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0] == "imagesLoaded"][0]
    assert row[1] == "4.1.4" and row[2] == "Wappalyzer (script URL)"
    finding = grouped(result)
    assert "imagesLoaded 4.1.4 in /js/imagesloaded.min.js?ver=4.1.4 (latest 5.0.0" in (
        finding.observed
    )
    assert "version unconfirmed" not in finding.observed
    assert any("| grep -oF" in r and "4.1.4" in r for r in finding.reproduce)
    assert "| imagesLoaded | 4.1.4 | 5.0.0 | None known |" in finding.markdown


@respx.mock
def test_wappalyzer_url_version_the_file_contradicts_is_dropped():
    no_advisories()
    # WordPress themes often put their own version in ?ver=
    ctx = script_ctx(
        f"{TARGET}js/imagesloaded.min.js?ver=6.4.2",
        "!function(){var a=1}();",
    )
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0] == "imagesLoaded"][0]
    assert row[1] == "Unknown" and "suggests 6.4.2, which the file does not hold" in row[2]
    assert "imagesLoaded: version unknown" in titles(result, Status.OBSERVATION)
    assert "Outdated JavaScript libraries" not in titles(
        result, Status.INFO, Status.LOW, Status.MEDIUM, Status.HIGH, Status.CRITICAL
    )


@respx.mock
def test_wappalyzer_version_without_an_npm_package_is_listed_not_assessed():
    no_advisories()
    ctx = make_ctx([make_page(TARGET, source="landing")])
    page = BrowserPage(
        url=TARGET, final_url=TARGET, js_properties={"CanvasJS.Chart.version": "v1.8.0"}
    )
    ctx.browser = BrowserData(pages=[page])
    RELOADED.append(BrowserData(pages=[page]))
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0] == "CanvasJS"][0]
    assert row[1:3] == ["1.8.0", "Wappalyzer (JS CanvasJS.Chart.version)"]
    assert row[6] == "Not looked up (no npm package)"
    na = [f for f in result.findings if f.title == "Library versions not looked up"][0]
    assert na.status == Status.NOT_ASSESSED and na.observed.endswith(": CanvasJS 1.8.0")


@respx.mock
def test_wappalyzer_never_overrides_a_version_jsgoblin_found():
    intel_routes()
    ctx = script_ctx(f"{TARGET}js/jquery.min.js?ver=9.9.9", "var x = 1;")
    ctx.browser = browser_data()
    RELOADED.append(browser_data())
    result = run(JSGoblin().run(ctx))
    versions_seen = [r[1] for r in result.tables[0].rows if r[0] == "jQuery"]
    assert versions_seen == ["1.12.4"]


def test_wappalyzer_names_map_to_npm_packages():
    from probegoblin.modules.javascript import wappalyzer_package

    assert wappalyzer_package("Popper", "1.16.1") == ("popper.js", "Popper")
    assert wappalyzer_package("Popper", "2.11.8") == ("@popperjs/core", "Popper")
    assert wappalyzer_package("D3", "7.8.5") == ("d3", "D3.js")  # alias to js_runtime
    assert wappalyzer_package("GSAP", "3.10.4") == ("gsap", "GSAP")  # js_runtime name
    assert wappalyzer_package("Typed.js", "2.0.11") == ("typed.js", "Typed.js")
    assert wappalyzer_package("CanvasJS", "1.8.0") == (None, "CanvasJS")


def test_version_text_needs_the_whole_version():
    from probegoblin.modules.javascript import version_text

    assert version_text("x /*! imagesLoaded v4.1.4 */", "4.1.4") == "x /*! imagesLoaded v4.1.4"
    assert version_text('a,version:"4.1.4",b', "4.1.4") == 'a,version:"4.1.4'
    assert version_text("v4.1.40 and 14.1.4 and 4.1.4.2", "4.1.4") is None
    assert version_text("version 2", "2") is None  # too common without a dot


@respx.mock
def test_replaced_package_says_what_replaced_it():
    respx.post("https://api.osv.dev/v1/querybatch").respond(json={"results": [{}]})
    respx.get("https://registry.npmjs.org/@fancyapps/fancybox").respond(
        json={
            "dist-tags": {"latest": "3.5.7"},
            "versions": {"3.5.7": {}},
            "time": {"3.5.7": "2019-03-11T00:00:00Z"},
        }
    )
    respx.get("https://registry.npmjs.org/@fancyapps/ui").respond(
        json={"dist-tags": {"latest": "6.1.15"}, "versions": {"6.1.15": {}}, "time": {}}
    )
    respx.get(url__startswith="https://endoflife.date/").respond(404)
    ctx = make_ctx([make_page(TARGET, source="landing")])
    page = BrowserPage(
        url=TARGET,
        final_url=TARGET,
        runtime={"Fancybox": {"version": "3.5.7", "expression": "jQuery.fancybox.version"}},
    )
    ctx.browser = BrowserData(pages=[page])
    RELOADED.append(BrowserData(pages=[page]))
    result = run(JSGoblin().run(ctx))
    row = [r for r in result.tables[0].rows if r[0] == "Fancybox"][0]
    assert row[3].startswith("3.5.7 (2019-03-11, npm); replaced by @fancyapps/ui 6.1.15")
    assert "Replaced by @fancyapps/ui" in row[6]
    finding = grouped(result)
    assert "Fancybox 3.5.7 in / (latest 3.5.7, replaced by @fancyapps/ui 6.1.15" in (
        finding.observed
    )
    assert finding.remediation == (
        "Fancybox: move to @fancyapps/ui (latest 6.1.15): "
        "https://www.npmjs.com/package/@fancyapps/ui"
    )
    assert "npmjs.com" not in finding.markdown
    assert "| Fancybox | 3.5.7 | Replaced by @fancyapps/ui 6.1.15 |" in finding.markdown


# File banners, libraries without a version, retire.js, xhr and css fingerprints

BANNERS = FIXTURES / "js" / "banners"


def banner(name):
    return (BANNERS / name).read_text("utf-8")


def library_rows(result):
    table = next(t for t in result.tables if t.title == "JavaScript libraries")
    return {r[0]: r for r in table.rows}


@respx.mock
def test_bootbox_is_versioned_from_its_banner():
    """Wappalyzer names Bootbox.js from the URL without a version; 0.1.3 then dropped it."""
    no_advisories("6.0.4")
    ctx = script_ctx(f"{TARGET}js/bootbox.min.js", banner("bootbox-5.5.2.min.js"))
    result = run(JSGoblin().run(ctx))
    row = library_rows(result)["Bootbox.js"]
    assert row[1:3] == ["5.5.2", "file banner"] and "Unconfirmed" not in row[6]
    finding = grouped(result)
    assert "Bootbox.js 5.5.2 in /js/bootbox.min.js (latest 6.0.4" in finding.observed
    assert finding.reproduce[0].endswith("| grep -oF '* bootbox.js 5.5.2'")


@respx.mock
def test_a_library_without_a_version_is_listed_as_unknown():
    no_advisories()
    ctx = script_ctx(f"{TARGET}js/bootbox.min.js", "!function(){}();")
    result = run(JSGoblin().run(ctx))
    assert library_rows(result)["Bootbox.js"][1] == "Unknown"
    unknown = next(f for f in result.findings if f.title == "Bootbox.js: version unknown")
    assert unknown.affected_url == f"{TARGET}js/bootbox.min.js"
    # slick's minified file states no version, so none is guessed.
    ctx = script_ctx(f"{TARGET}js/slick.min.js", banner("slick-1.8.1.min.js"))
    assert "Slick: version unknown" in titles(run(JSGoblin().run(ctx)), Status.OBSERVATION)


@respx.mock
def test_only_libraries_seen_on_the_site_are_listed():
    no_advisories()
    ctx = script_ctx(f"{TARGET}js/app.js", "var a = 1;")
    ctx.results["TechnologyGoblin"] = JSGoblin().result()
    ctx.tech = [
        Technology("OWL Carousel", None, ["JavaScript libraries"], ["script URL"]),
        Technology("jQuery", None, ["JavaScript libraries"], ["implied by OWL Carousel"]),
        Technology("Tailwind CSS", None, ["UI frameworks"], ["HTML"]),
        Technology("Nginx", "1.2.3", ["Web servers"], ["Server header"]),
    ]
    assert set(library_rows(run(JSGoblin().run(ctx)))) == {"Owl Carousel"}


@respx.mock
def test_runtime_version_beats_a_banner():
    intel_routes()
    ctx = script_ctx(f"{TARGET}js/x.js", "/*! jQuery JavaScript Library v9.9.9 */\nvar x = 1;")
    ctx.browser = browser_data()
    RELOADED.append(browser_data())
    assert library_rows(run(JSGoblin().run(ctx)))["jQuery"][1] == "1.12.4"


@respx.mock
def test_lodash_banner_is_neither_underscore_nor_lodash_1_8_3():
    no_advisories()
    ctx = script_ctx(f"{TARGET}js/lodash.min.js", banner("lodash-4.17.15.min.js"))
    result = run(JSGoblin().run(ctx))
    rows = library_rows(result)
    assert rows["Lodash"][1] == "Unknown" and "Underscore.js" not in rows
    assert "1.8.3" not in str([f.observed for f in result.findings])


@respx.mock
def test_a_banner_without_a_mapping_is_listed_not_looked_up():
    no_advisories()
    code = (
        "/*! Fizzbuzz Slider v2.0.1 */a();/*! Owl Carousel v2.3.4 */b();"
        "/*! Autoplay Plugin v2.3.4 */c();"
    )
    result = run(JSGoblin().run(script_ctx(f"{TARGET}js/bundle.js", code)))
    finding = next(f for f in result.findings if f.title == "Library versions not looked up")
    # The plugin is part of Owl Carousel: same file, same version.
    assert finding.observed.endswith(": Fizzbuzz Slider 2.0.1")
    assert set(library_rows(result)) == {"Fizzbuzz Slider", "Owl Carousel"}


@respx.mock
def test_a_banner_that_changed_is_unconfirmed():
    no_advisories("6.0.4")
    url = f"{TARGET}js/bootbox.min.js"
    ctx = script_ctx(url, banner("bootbox-5.5.2.min.js"))
    respx.get(url).respond(200, text=banner("bootbox-4.4.0.js"))
    row = library_rows(run(JSGoblin().run(ctx)))["Bootbox.js"]
    assert row[1] == "5.5.2" and "Unconfirmed" in row[6]


def test_retire_report_is_read():
    text = (FIXTURES / "retire" / "deep.json").read_text()
    urls = {f"script-00{n}.js": f"{TARGET}{n}.js" for n in (1, 2, 3)}
    hits = {(h.npm, h.version, h.source) for h in _retire.parse_tool(text, urls)}
    assert hits == {
        ("jquery", "3.6.0", f"{TARGET}1.js"),
        ("lodash", "4.17.15", f"{TARGET}2.js"),
        ("handlebars", "4.0.11", f"{TARGET}3.js"),
    }


def fake_retire(tmp_path, monkeypatch, script):
    path = tmp_path / "retire"
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)
    monkeypatch.setattr(_retire, "find_tool", lambda tool: str(path))


@respx.mock
def test_retire_results_are_merged_by_package(tmp_path, monkeypatch):
    no_advisories()
    log = tmp_path / "args"
    copy = 'eval "out=\\${$#}"\n'  # the last argument is --outputpath's file
    # Exit code 13 is how retire says it found vulnerable libraries.
    fake_retire(
        tmp_path,
        monkeypatch,
        f'echo "$@" > {log}\nls "$4" >> {log}\n{copy}'
        f'cp "{FIXTURES / "retire" / "deep.json"}" "$out"\nexit 13\n',
    )
    jquery = "/*! jQuery v3.6.0 | (c) OpenJS */ var a;"
    ctx = script_ctx(f"{TARGET}js/jquery.min.js", jquery)
    lodash = make_page(f"{TARGET}v.js", body='T.VERSION="4.17.15"', source="js")
    respx.get(lodash.url).respond(
        200, text='T.VERSION="4.17.15"', headers={"Content-Type": "text/javascript"}
    )
    ctx.store.js.append(lodash)
    result = run(JSGoblin().run(ctx))
    rows = [r for r in result.tables[0].rows if r[0] in ("jQuery", "Lodash", "lodash")]
    assert [r[1] for r in rows] == ["3.6.0", "4.17.15"]  # nothing twice
    assert rows[0][2] == "retire.js, version banner" and rows[1][2] == "retire.js"
    assert "Unconfirmed" not in rows[1][6]
    said = log.read_text().split("\n")
    assert said[0].startswith("--deep --verbose --jspath ")
    assert "--outputformat json --outputpath " in said[0]
    assert said[1:3] == ["script-001.js", "script-002.js"]  # neutral names
    assert not any(f.title == "retire.js second opinion" for f in result.findings)


@pytest.mark.parametrize(
    ("script", "reason"),
    [
        (None, "retire not installed (npm install -g retire)"),
        ("sleep 30", "retire timed out after 1 seconds"),
        ("echo 'Error: no network' >&2; exit 1", "retire exited with code 1 and no report: Error"),
    ],
)
@respx.mock
def test_retire_says_why_it_did_not_run(tmp_path, monkeypatch, script, reason):
    no_advisories()
    if script is None:
        monkeypatch.setattr(_retire, "find_tool", lambda tool: None)
    else:
        fake_retire(tmp_path, monkeypatch, script + "\n")
    ctx = script_ctx(f"{TARGET}js/app.js", "var a = 1;")
    ctx.settings.tool_limits.retire = 1
    result = run(JSGoblin().run(ctx))
    note = next(f for f in result.findings if f.title == "retire.js second opinion")
    assert note.status == Status.NOT_ASSESSED and reason in note.observed


def test_xhr_and_css_fingerprints():
    from probegoblin.core.browser import NetResponse
    from probegoblin.modules import _fingerprints

    ctx = make_ctx([make_page(TARGET, source="landing")])
    ctx.browser = BrowserData(
        pages=[
            BrowserPage(
                url=TARGET, dom="<html><style>:root{--tw-rotate:0}</style><body></body></html>"
            )
        ],
        responses=[
            NetResponse("https://api.db-ip.com/v2/free?x=1", 200, "fetch", TARGET),
            NetResponse("https://www.paypal.com/x", 200, "image", TARGET),
        ],
        stylesheets=[Script(f"{TARGET}a.css", ".monaco-editor{color:red}", TARGET)],
    )
    found, _ = _fingerprints.match(_fingerprints.collect(ctx.store, ctx.browser))
    how = {d.name: d.evidence for d in found}
    assert how["db-ip"] == ["XHR request"]
    assert "CSS" in how["Tailwind CSS"] and "CSS" in how["Monaco Editor"]
    assert "PayPal" not in how  # an image is not an XHR request


def test_update_replaces_the_name_map_and_latest_sources(tmp_path):
    """0.1.3 listed these two for updating but had no check for them, so they never were."""
    data = FIXTURES.parent.parent / "probegoblin/data"

    def handler(request):
        file = data / str(request.url).rsplit("/", 1)[-1]
        return httpx.Response(200, text=file.read_text()) if file.is_file() else httpx.Response(404)

    up = updater(tmp_path, httpx.MockTransport(handler))
    for name in OWN_FILES:
        assert up.own(name).ok, name
        assert (tmp_path / "data" / name).read_text() == (data / name).read_text()


@respx.mock
def test_fix_links_to_the_latest_release():
    no_advisories("6.0.4")
    ctx = script_ctx(f"{TARGET}js/bootbox.min.js", banner("bootbox-5.5.2.min.js"))
    finding = grouped(run(JSGoblin().run(ctx)))
    page = "https://www.npmjs.com/package/bootbox"
    assert finding.remediation == f"Bootbox.js: plan an upgrade to 6.0.4: {page}"
    rows = dict(export._rows(finding, ["remediation"], lambda text: text))
    assert f'6.0.4: <a href="{page}" rel="noreferrer">{page}</a></div>' in rows["Fix"]


def test_links_in_fix_cannot_carry_markup():
    text = export._e('see https://a.example/"><script>x</script>, ok', lambda t: t)
    linked = export._linked(text)
    assert linked.count("<a href=") == 1 and "<script" not in linked
    assert '<a href="https://a.example/" rel="noreferrer">' in linked


# Fix: one line per library, ending with where to get the latest release

NPM = "https://www.npmjs.com/package"


@pytest.mark.parametrize(
    ("name", "npm", "fix", "info", "line"),
    [
        (  # its own download page; the fix is in an older major line, so both are named
            "Bootstrap",
            "bootstrap",
            "3.4.2",
            PackageInfo("5.3.9", "2026-11-11", None),
            "upgrade to 3.4.2 or later (latest 5.3.9): https://getbootstrap.com/docs/versions/",
        ),
        (  # GitHub, latest from a release
            "WOW",
            "wowjs",
            None,
            PackageInfo("1.3.0", "2016-10-04", None, source="GitHub matthieua/WOW"),
            "plan an upgrade to 1.3.0: https://github.com/matthieua/WOW/releases",
        ),
        (  # GitHub, latest from a tag: the releases page would be empty
            "MooTools",
            "mootools",
            None,
            PackageInfo("1.6.0", None, None, source="GitHub mootools/mootools-core"),
            "plan an upgrade to 1.6.0: https://github.com/mootools/mootools-core/tags",
        ),
        (  # a url source
            "SheetJS",
            "xlsx",
            "0.20.2",
            PackageInfo("0.20.3", None, None, source="https://cdn.sheetjs.com/", at_least=True),
            "upgrade to 0.20.2 or later (latest 0.20.3 or later): https://cdn.sheetjs.com/",
        ),
        (  # npm, the exact package
            "Clipboard.js",
            "clipboard",
            None,
            PackageInfo("2.0.11", "2022-05-04", None),
            f"plan an upgrade to 2.0.11: {NPM}/clipboard",
        ),
        (  # replaced: the successor
            "Popper",
            "popper.js",
            None,
            PackageInfo(
                "1.16.1", None, None, successor="@popperjs/core", successor_latest="2.11.8"
            ),
            f"move to @popperjs/core (latest 2.11.8): {NPM}/@popperjs/core",
        ),
        (  # deprecated with nothing to replace it: no link, even with a download page
            "AngularJS",
            "angular",
            "1.8.0",
            PackageInfo("1.8.3", "2022-04-07", None, deprecated="support has ended"),
            "move to a maintained alternative (deprecated, known vulnerabilities fixed in 1.8.0)",
        ),
        (  # the latest version could not be read
            "jQuery",
            "jquery",
            "3.5.0",
            None,
            "upgrade to 3.5.0 or later: https://jquery.com/download/",
        ),
    ],
)
def test_upgrade_line_for_each_kind_of_link(name, npm, fix, info, line):
    latest = info.latest if info else None
    assert _upgrade(name, fix, latest, info, download_page(npm, info)) == f"{name}: {line}"


@respx.mock
def test_single_library_findings_end_with_the_link_too():
    intel_routes()
    page = BrowserPage(
        url=TARGET,
        final_url=TARGET,
        runtime={
            "jQuery": {"version": "1.12.4", "expression": "jQuery.fn.jquery"},
        },
    )
    ctx = make_ctx([make_page(TARGET, source="landing")])
    ctx.browser = BrowserData(pages=[page])  # no second look: stays its own MANUAL CHECK
    result = run(JSGoblin().run(ctx))
    found = next(f for f in result.findings if f.title == "jQuery 1.12.4 has known vulnerabilities")
    assert found.status == Status.MANUAL_CHECK
    assert found.remediation == (
        "jQuery: upgrade to 3.5.0 or later (latest 4.1.0): https://jquery.com/download/"
    )


def fix_finding(*lines):
    return Finding(
        module="JSGoblin",
        finding_id="JS-001",
        title="Outdated JavaScript libraries",
        status=Status.LOW,
        affected_url=TARGET,
        why_it_matters="Why.",
        remediation="\n".join(lines),
        reproduce=[f"curl -s {TARGET}"],
    )


@pytest.mark.parametrize("width", [40, 60, 80, 120])
def test_a_link_in_fix_is_never_split_in_the_terminal_or_save(width):
    links = [
        "https://jquery.com/download/",
        f"{NPM}/@materializecss/materialize",
        "https://www.chartjs.org/docs/latest/getting-started/installation.html",
    ]
    finding = fix_finding(
        *(f"Library {n}: plan an upgrade to 2.0: {u}" for n, u in enumerate(links))
    )
    shown = io.StringIO()
    console = Console(file=shown, record=True, width=width, no_color=True, highlight=False)
    Renderer(console)._finding(finding)
    for text in (shown.getvalue(), console.export_text(clear=False)):
        lines = text.splitlines()
        for link in links:
            assert any(link in line for line in lines), link
        # Only a link too long for the column runs past the edge; the rest is laid out as before.
        assert all(len(line) <= width for line in lines if not any(u in line for u in links))
        assert "Reproduce" in text and "\ue000" not in text


def test_a_link_in_fix_is_never_split_with_several_targets():
    link = f"{NPM}/@materializecss/materialize"
    results = [
        TargetResult(
            target=f"https://{name}.example/",
            host=f"{name}.example",
            modules=[
                ModuleResult(
                    module="JSGoblin",
                    findings=[fix_finding(f"Materialize: {name}: {link}")],  # differs per target
                )
            ],
        )
        for name in ("a", "b")
    ]
    console = Console(file=io.StringIO(), record=True, width=60, highlight=False)
    renderer = Renderer(console)
    for group in estate.prepare(results)[0]:
        renderer._group(group, ["a", "b"], 2)
    assert sum(link in line for line in console.export_text().splitlines()) == 2


def test_a_link_in_fix_does_not_wrap_in_html():
    assert ".why a {{ white-space: nowrap; }}" in export.TEMPLATE
