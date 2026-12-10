"""Several targets reported as one assessment: overview, findings once, shared infrastructure."""

from __future__ import annotations

import io
import json

from rich.console import Console

from probegoblin.core.config import Settings
from probegoblin.core.models import Finding, ModuleResult, Status, Table, TargetResult
from probegoblin.output import estate, export
from probegoblin.output.terminal import Renderer

TLS_TABLE = Table(
    title="TLS",
    columns=["Check", "Result"],
    rows=[["TLS 1.0", "offered"], ["TLS 1.3", "offered"]],
)


def finding(module, prefix, number, title, status, url, observed, **extra):
    return Finding(
        finding_id=f"{prefix}-{number:03d}",
        module=module,
        title=title,
        status=status,
        affected_url=url,
        observed=observed,
        why_it_matters=extra.pop("why", f"Why {title}"),
        remediation=extra.pop("fix", f"Fix {title}"),
        reproduce=[f"curl -sI '{url}'"],
        **extra,
    )


def target(host, ips, findings, tables=None, **extra):
    url = f"https://{host}/"
    modules: dict[str, ModuleResult] = {}
    for item in findings:
        item.affected_url = item.affected_url or url
        item.reproduce = [f"curl -sI '{item.affected_url}'"]
        modules.setdefault(item.module, ModuleResult(module=item.module)).findings.append(item)
    tls = modules.setdefault("TLSGoblin", ModuleResult(module="TLSGoblin"))
    tls.tables = tables if tables is not None else [TLS_TABLE.model_copy(deep=True)]
    return TargetResult(
        target=url,
        host=host,
        ips=ips,
        tls_summary=extra.pop("tls", "TLS 1.0 to 1.3, cert *.example.com"),
        waf_summary=extra.pop("waf", "Cloudflare (header)"),
        tech_summary=extra.pop("tech", ["nginx"]),
        requests_sent=extra.pop("sent", 120),
        modules=list(modules.values()),
        **extra,
    )


def estate_results() -> list[TargetResult]:
    csp = "Content-Security-Policy weaknesses"
    shared_ip = ["203.0.113.10"]
    shop = target(
        "shop.example.com",
        shared_ip,
        [
            finding(
                "HeaderGoblin", "HDR", 1, csp, Status.MEDIUM, "", "'unsafe-inline'; no object-src"
            ),
            finding("HeaderGoblin", "HDR", 2, "HSTS missing", Status.LOW, "", "no header"),
            finding(
                "TLSGoblin", "TLS", 1, "Weaker ciphers offered", Status.LOW, "", "TLS 1.0, CBC"
            ),
            finding(
                "CookieGoblin", "COO", 1, "Remember me option on login form", Status.LOW, "", "rm"
            ),
            finding("HeaderGoblin", "HDR", 3, "X-Frame-Options set", Status.OK, "", "DENY"),
        ],
    )
    api = target(
        "api.example.com",
        shared_ip,
        [
            finding(
                "CorsGoblin", "COR", 1, "Credentialed CORS", Status.MEDIUM, "", "evil reflected"
            ),
            finding("HeaderGoblin", "HDR", 1, "HSTS missing", Status.LOW, "", "no header"),
            finding(
                "TLSGoblin", "TLS", 1, "Weaker ciphers offered", Status.LOW, "", "TLS 1.0, CBC"
            ),
        ],
        tech=["Express"],
    )
    admin = target(
        "admin.example.com",
        ["198.51.100.7"],
        [
            finding(
                "DisclosureGoblin", "DSC", 1, "Admin interface reachable", Status.MEDIUM, "", "401"
            ),
            finding("HeaderGoblin", "HDR", 1, csp, Status.MEDIUM, "", "'unsafe-inline'"),
            finding("TLSGoblin", "TLS", 1, "Weaker ciphers offered", Status.INFO, "", "TLS 1.1"),
        ],
        tables=[Table(title="TLS", columns=["Check", "Result"], rows=[["TLS 1.1", "offered"]])],
        tls="TLS 1.1 to 1.2, own cert",
        waf="No WAF identified by wafw00f",
    )
    skipped = TargetResult(
        target="https://old.example.com/", host="old.example.com", skipped_reason="does not resolve"
    )
    return [shop, api, admin, skipped]


def render(results, verbose=False, width=140) -> str:
    buffer = io.StringIO()
    console = Console(width=width, file=buffer, color_system=None, highlight=False)
    renderer = Renderer(console, verbose=verbose)
    renderer.report(results)
    renderer.sign_off(results)
    return buffer.getvalue()


def test_groups_findings_worst_and_widest_first():
    groups = estate.group_findings(estate_results())
    titles = [(g.title, g.status, g.targets) for g in groups]
    assert titles[0] == ("Content-Security-Policy weaknesses", Status.MEDIUM, [0, 2])
    assert [t for t, _, _ in titles[:3]] == [
        "Content-Security-Policy weaknesses",
        "Credentialed CORS",
        "Admin interface reachable",
    ]
    ciphers = next(g for g in groups if g.title == "Weaker ciphers offered")
    assert ciphers.status == Status.LOW
    assert ciphers.status_on(2) == Status.INFO
    assert groups[-1].status == Status.OK


def test_ids_are_shared_across_targets():
    results = estate_results()
    groups, _ = estate.prepare(results)
    hsts = next(g for g in groups if g.title == "HSTS missing")
    assert {f.finding_id for _, f in hsts.instances} == {hsts.finding_id}
    csp = next(g for g in groups if g.title.startswith("Content-Security"))
    assert csp.finding_id == "HDR-001"
    assert hsts.finding_id == "HDR-002"
    # Running it again keeps the same numbers, so the exports match the terminal.
    again, _ = estate.prepare(results)
    assert [g.finding_id for g in again] == [g.finding_id for g in groups]


def test_same_and_differing_fields():
    groups = estate.group_findings(estate_results())
    hsts = next(g for g in groups if g.title == "HSTS missing")
    same, differ = estate.split_fields(hsts)
    assert "observed" in same and "why_it_matters" in same
    assert differ == ["reproduce"]
    assert estate.identical(hsts)
    csp = next(g for g in groups if g.title.startswith("Content-Security"))
    assert not estate.identical(csp)


def test_shared_infrastructure_needs_an_ip_tls_or_table_in_common():
    shared = estate.shared_infrastructure(estate_results())
    assert len(shared) == 1
    group = shared[0]
    assert group.targets == [0, 1]
    names = [name for name, _ in group.facts]
    assert names == ["IP", "TLS", "WAF"]  # tech differs, so it is not shared
    assert [t.title for _, t in group.tables] == ["TLS"]


def test_labels_add_the_path_when_hosts_repeat():
    results = [
        TargetResult(target="https://a.example/app1", host="a.example"),
        TargetResult(target="https://a.example/app2/", host="a.example"),
        TargetResult(target="https://b.example/", host="b.example"),
    ]
    assert estate.labels(results) == ["a.example/app1", "a.example/app2", "b.example"]


def test_terminal_reads_as_one_assessment():
    out = render(estate_results())
    assert out.index("Overview") < out.index("Findings across 3 targets")
    assert out.index("Findings across 3 targets") < out.index("Shared infrastructure")
    assert out.index("Shared infrastructure") < out.index("Targets")
    # Each finding once, with why and fix once.
    assert out.count("Why HSTS missing") == 1
    assert out.count("Why Content-Security-Policy weaknesses") == 1
    assert "2 of 3 targets, same result" in out
    assert "3 of 3 targets" in out
    # Per target commands are kept, so each can be reproduced.
    assert "curl -sI 'https://shop.example.com/'" in out
    assert "curl -sI 'https://api.example.com/'" in out
    assert "Shared by 2 targets" in out
    assert "TLS: same on api.example.com, shown under Shared infrastructure" in out
    assert "Skipped  old.example.com: does not resolve" in out
    assert "1 ok (use --verbose to list)" in out
    assert "X-Frame-Options set" not in out
    # The old per target sections and counts table are gone.
    assert "All targets" not in out
    assert "Summary    " not in out


def test_terminal_marks_a_lower_severity_on_one_target():
    out = render(estate_results())
    block = out[out.index("Weaker ciphers offered") :]
    assert "admin.example.com   INFO " in block


def test_verbose_lists_passed_checks():
    out = render(estate_results(), verbose=True)
    assert "X-Frame-Options set" in out
    assert "use --verbose" not in out


def test_narrow_terminal_numbers_the_matrix_columns():
    out = render(estate_results(), width=80)
    assert "   1  shop.example.com" in out


def test_one_target_keeps_the_per_target_layout():
    results = estate_results()[:1]
    out = render(results)
    assert "Overview" not in out
    assert "Summary    " in out
    assert results[0].modules[0].findings[0].finding_id == "HDR-001"


def test_exports_carry_the_run_wide_ids():
    results = estate_results()
    render(results)
    data = json.loads(export.to_json(results, Settings(), lambda v: v or ""))
    ids = {
        f["title"]: f["finding_id"]
        for t in data["targets"]
        for m in t["modules"]
        for f in m["findings"]
    }
    assert ids["HSTS missing"] == "HDR-002"


def test_html_has_both_views():
    results = estate_results()
    page = export.to_html(results, Settings(), lambda v: v or "")
    assert 'id="view-finding"' in page and 'id="view-target"' in page
    assert "Shared by 2 targets" in page
    assert page.count('class="finding group"') == len([g for g in estate.group_findings(results)])
    single = export.to_html(results[:1], Settings(), lambda v: v or "")
    assert 'id="view-finding"' not in single


def test_html_report_csp_allows_only_its_own_script():
    import base64
    import hashlib
    import re

    page = export.to_html(estate_results(), Settings(), lambda v: v or "")
    policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert policy.startswith("default-src 'none'; script-src 'sha256-")
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    assert len(scripts) == 1 and scripts[0] == export.SCRIPT
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode()
    assert f"'sha256-{digest}'" in policy
