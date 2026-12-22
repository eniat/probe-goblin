from __future__ import annotations

import re

from probegoblin.core import csp
from probegoblin.core.models import Status
from probegoblin.modules.headers import HeaderGoblin, parse_hsts
from tests.conftest import TARGET, make_ctx, make_page, run

GOOD = [
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; "
        "base-uri 'none'",
    ),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
]


def results(headers, body="<html><title>x</title></html>"):
    ctx = make_ctx([make_page(TARGET, headers=headers, body=body, source="landing")])
    return run(HeaderGoblin().run(ctx)).findings


PROBLEMS = (Status.CRITICAL, Status.HIGH, Status.MEDIUM, Status.LOW)
GROUPED = re.compile(r"^\d+\. ([A-Z]+) (.+?)(?:: |$)", re.M)


def by_status(findings, *statuses):
    """Titles at these levels, including each problem folded into a grouped finding."""
    titles = set()
    for f in findings:
        if f.status in statuses:
            titles.add(f.title)
        if f.title.endswith(" weaknesses"):
            for level, title in GROUPED.findall(f.observed or ""):
                if Status[level] in statuses:
                    titles.add(title)
    return titles


def test_well_configured_page_has_no_issues():
    findings = results(GOOD)
    assert by_status(findings, *PROBLEMS) == set()
    assert "CSP 'unsafe-inline' neutralised" not in by_status(findings, Status.OK)
    assert "HSTS max-age" in by_status(findings, Status.OK)


def test_missing_everything():
    findings = results([])
    assert {
        "Content-Security-Policy not enforced",
        "Strict-Transport-Security not set",
    } <= by_status(findings, Status.LOW)
    assert "X-Content-Type-Options not set" in by_status(findings, Status.INFO)


def test_report_only_is_not_enforced():
    findings = results([("Content-Security-Policy-Report-Only", "default-src 'self'")])
    hit = [f for f in findings if f.title == "Content-Security-Policy not enforced"][0]
    assert "Report-Only only" in hit.observed


def test_unsafe_inline_issue_and_neutralised():
    weak = results([("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")])
    assert "CSP allows inline scripts" in by_status(weak, Status.LOW)
    nonce = results(
        [("Content-Security-Policy", "script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'")]
    )
    assert "CSP allows inline scripts" not in by_status(nonce, *PROBLEMS)
    assert "CSP 'unsafe-inline' neutralised" in by_status(nonce, Status.OK)


def test_wildcards_and_schemes():
    for policy in ("script-src *", "script-src https:", "default-src 'self' data:"):
        issues = by_status(results([("Content-Security-Policy", policy)]), Status.LOW)
        assert "CSP allows scripts from any host or scheme" in issues, policy
    strict = results([("Content-Security-Policy", "script-src 'nonce-a' 'strict-dynamic' https:")])
    assert "CSP allows scripts from any host or scheme" not in by_status(strict, *PROBLEMS)


def test_known_bypass_host():
    findings = results([("Content-Security-Policy", "script-src 'self' https://www.google.com")])
    hit = [f for f in findings if f.status == Status.LOW and "known bypasses" in f.observed]
    assert hit and "www.google.com" in hit[0].observed
    assert hit[0].title == "Content-Security-Policy weaknesses"  # grouped with object-src etc.


def test_needs_eval_bypass_only_with_unsafe_eval():
    without = results([("Content-Security-Policy", "script-src www.googletagmanager.com")])
    assert "CSP allowlists hosts with known bypasses" not in by_status(without, *PROBLEMS)


def test_object_src_and_base_uri():
    findings = results([("Content-Security-Policy", "script-src 'self'")])
    assert {"CSP object-src is not 'none'", "CSP has no base-uri"} <= by_status(
        findings, Status.INFO
    )
    grouped = [f for f in findings if f.title == "Content-Security-Policy weaknesses"][0]
    assert grouped.status == Status.INFO and grouped.observed.endswith(
        "Policy: [header] script-src 'self'"
    )
    nonce = results([("Content-Security-Policy", "script-src 'nonce-a'; object-src 'none'")])
    single = [f for f in nonce if f.title == "CSP has no base-uri"]
    assert single and single[0].status == Status.INFO  # one problem keeps its own title


def test_meta_policy_ignores_frame_ancestors():
    body = (
        '<html><head><meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'self'; frame-ancestors 'none'\"></head></html>"
    )
    findings = results([], body=body)
    assert "Content-Security-Policy not enforced" not in by_status(findings, *PROBLEMS)
    assert "CSP directives ignored in meta policy" in by_status(findings, Status.INFO)


def test_every_enforced_policy_must_be_weak():
    findings = results(
        [
            ("Content-Security-Policy", "script-src 'unsafe-inline' *"),
            ("Content-Security-Policy", "script-src 'self'"),
        ]
    )
    assert "CSP allows inline scripts" not in by_status(findings, *PROBLEMS)


def test_hsts():
    assert parse_hsts("max-age=10; max-age=20")[1] == ["duplicate max-age directive"]
    assert parse_hsts("includeSubDomains")[1] == ["no max-age directive"]
    short = results([("Strict-Transport-Security", "max-age=86400")])
    assert "HSTS max-age below one year" in by_status(short, Status.INFO)
    grouped = [f for f in short if f.title == "Strict-Transport-Security weaknesses"][0]
    assert grouped.status == Status.INFO
    assert grouped.observed.splitlines() == [
        "1. INFO HSTS max-age below one year: 86400 seconds, about 1 days",
        "2. INFO HSTS without includeSubDomains",
        "Strict-Transport-Security: max-age=86400",
    ]
    zero = results([("Strict-Transport-Security", "max-age=0; includeSubDomains")])
    assert "HSTS max-age is 0" in by_status(zero, Status.LOW)
    bad = results([("Strict-Transport-Security", "max-age=1; max-age=2")])
    assert "HSTS header is invalid" in by_status(bad, Status.LOW)


def test_hsts_over_http_noted():
    ctx = make_ctx(
        [
            make_page(
                "http://app.example.com/",
                headers=[("Strict-Transport-Security", "max-age=31536000")],
                source="landing",
            )
        ],
        target="http://app.example.com/",
    )
    findings = run(HeaderGoblin().run(ctx)).findings
    assert "HSTS sent over plain HTTP" in by_status(findings, Status.INFO)
    assert "Strict-Transport-Security not set" not in by_status(findings, *PROBLEMS)


def test_x_xss_protection_never_recommends_mode_block():
    findings = results([("X-XSS-Protection", "1; mode=block")])
    hit = [f for f in findings if f.title == "Deprecated X-XSS-Protection filter enabled"][0]
    assert hit.status == Status.INFO
    assert "mode=block" not in (hit.remediation or "")
    assert "X-XSS-Protection" in by_status(results([("X-XSS-Protection", "0")]), Status.OK)


def test_referrer_policy():
    assert "Referrer-Policy unsafe-url" in by_status(
        results([("Referrer-Policy", "unsafe-url")]), Status.INFO
    )
    assert "Referrer-Policy no-referrer-when-downgrade" in by_status(
        results([("Referrer-Policy", "no-referrer-when-downgrade")]), Status.INFO
    )
    assert "Referrer-Policy value not recognised" in by_status(
        results([("Referrer-Policy", "banana")]), Status.INFO
    )
    fallback = results([("Referrer-Policy", "no-referrer, strict-origin-when-cross-origin")])
    assert "Referrer-Policy" in by_status(fallback, Status.OK)


def test_differences_between_pages_are_reported():
    login = make_page(f"{TARGET}login", headers=[("X-Content-Type-Options", "nosniff")])
    landing = make_page(TARGET, headers=GOOD, source="landing")
    ctx = make_ctx([landing, login])
    findings = run(HeaderGoblin().run(ctx)).findings
    missing = [f for f in findings if f.title == "Content-Security-Policy not enforced"]
    assert missing and missing[0].affected_url == f"{TARGET}login"


def test_every_issue_has_a_safe_reproduce_command():
    for finding in results([]):
        if finding.status in (*PROBLEMS, Status.INFO, Status.MANUAL_CHECK):
            assert finding.reproduce
            assert all(cmd.startswith("curl -sI") for cmd in finding.reproduce)


def test_csp_parser():
    policy = csp.parse_policy("Script-Src 'SELF' https://A.example.com; script-src *", "header")
    assert policy.directives["script-src"] == ["'self'", "https://A.example.com"]
    assert policy.duplicates == ["script-src"]


def test_spectre_isolation_lists_each_missing_header():
    findings = results([("Cross-Origin-Opener-Policy", "same-origin-allow-popups")])
    found = [f for f in findings if f.title == "Insufficient site isolation against Spectre"]
    assert len(found) == 1 and found[0].status == Status.INFO
    assert found[0].observed.splitlines() == [
        "1. Cross-Origin-Opener-Policy is same-origin-allow-popups, not same-origin",
        "2. Cross-Origin-Embedder-Policy not set",
        "3. Cross-Origin-Resource-Policy not set",
    ]
    assert "Site isolation against Spectre" in by_status(results(GOOD), Status.OK)


def test_csp_nonce_does_not_split_a_finding_by_page():
    def page(url, nonce, source="known_path"):
        policy = f"script-src 'nonce-{nonce}' 'unsafe-eval'"
        return make_page(url, headers=[("Content-Security-Policy", policy)], source=source)

    ctx = make_ctx([page(TARGET, "aaa111", "landing"), page(f"{TARGET}login", "bbb222")])
    found = [f for f in run(HeaderGoblin().run(ctx)).findings if "Content-Security" in f.title]
    assert len(found) == 1
    assert "'nonce-...'" in found[0].observed and f"Also on: {TARGET}login" in found[0].observed
