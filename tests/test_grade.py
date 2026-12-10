"""GradeGoblin: Observatory-style header grade."""

from __future__ import annotations

import respx

from probegoblin.core import cookies as cookielib
from probegoblin.core.htmlparse import parse_html
from probegoblin.core.models import Hop, Status
from probegoblin.modules import grade
from probegoblin.modules.grade import GradeGoblin, Result
from tests.conftest import TARGET, make_ctx, make_page, run

STRONG = [
    ("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=63072000"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
]


def page(headers, body="<html></html>"):
    return make_page(TARGET, headers=headers, body=body, source="landing")


def test_grade_boundaries_match_the_observatory():
    assert [grade.grade_for(s) for s in (135, 100, 99, 90, 89, 85, 72, 64, 50, 47, 25, 24)] == [
        "A+", "A+", "A", "A", "A-", "A-", "B", "C+", "C", "C-", "D-", "F",
    ]  # fmt: skip
    assert grade.grade_for(-40) == "F"


def test_bonuses_only_count_from_90():
    assert grade.final_score([Result("a", "", -5), Result("b", "", 10)]) == 105
    assert grade.final_score([Result("a", "", -20), Result("b", "", 10)]) == 80


def test_csp_results():
    def csp(value):
        p = page([("Content-Security-Policy", value)])
        return grade.test_csp(p, None, https=True).modifier

    assert csp("default-src 'none'") == 10
    assert csp("default-src 'self'") == 5
    assert csp("default-src 'self'; style-src 'self' 'unsafe-inline'") == 0
    assert csp("default-src 'self'; script-src 'self' 'unsafe-eval'") == -10
    assert csp("script-src 'self' 'unsafe-inline'") == -20  # no object-src either
    assert csp("default-src 'self'; script-src 'nonce-abc' 'unsafe-inline'") == 5
    assert csp("default-src 'self'; script-src 'strict-dynamic'") == -25
    assert grade.test_csp(page([]), None, https=True).modifier == -25


def test_cookie_results():
    def cookies(*values, hsts=False):
        parsed = [cookielib.parse_set_cookie(v) for v in values]
        return grade.test_cookies(parsed, hsts).modifier

    assert cookies() == 0
    assert cookies("sessionid=x; Secure; HttpOnly; SameSite=Lax") == 5
    assert cookies("sessionid=x; Secure; HttpOnly") == 0
    assert cookies("sessionid=x; Secure") == -30
    assert cookies("sessionid=x; HttpOnly") == -40
    assert cookies("sessionid=x; HttpOnly", hsts=True) == -10
    assert cookies("pref=x") == -20


def test_redirection_results():
    def redirect(*urls):
        p = make_page(urls[0])
        p.chain = [Hop(url=u, status=301, headers=[]) for u in urls]
        return grade.test_redirection("http://app.example.com/", p).modifier

    assert redirect("http://app.example.com/", TARGET) == 0
    assert redirect("http://app.example.com/") == -20
    assert redirect("http://app.example.com/", "http://app.example.com/x", TARGET) == -10
    assert redirect("http://app.example.com/", "https://www.example.com/") == -5
    assert grade.test_redirection("http://app.example.com/", None).modifier == 0


def test_sri_results():
    def sri(body):
        return grade.test_sri(page([], body), parse_html(body), "app.example.com").modifier

    assert sri("<p>no scripts</p>") == 0
    assert sri('<script src="/a.js"></script>') == 0
    assert sri('<script src="https://cdn.example.org/a.js"></script>') == -5
    assert sri('<script src="http://cdn.example.org/a.js"></script>') == -50
    assert sri('<script src="https://cdn.example.org/a.js" integrity="sha384-x"></script>') == 5
    assert sri('<script src="https://static.example.com/a.js"></script>') == 0  # same site


@respx.mock
def test_strong_site_scores_a_plus_and_feeds_the_summary():
    respx.get(TARGET).respond(200)
    respx.get("http://app.example.com/").respond(301, headers={"Location": TARGET})
    ctx = make_ctx([page(STRONG)])
    result = run(GradeGoblin().run(ctx))
    assert ctx.summary["grade"] == "A+ (130/100)"
    found = result.findings[0]
    assert found.title == "Header grade" and found.status == Status.OBSERVATION
    assert result.tables[0].title == "Header grade A+ (130/100)"


@respx.mock
def test_bare_site_scores_f_and_lists_the_penalties():
    respx.get(TARGET).respond(200)
    respx.get("http://app.example.com/").respond(200, html="<p>plain</p>")
    ctx = make_ctx([page([])])
    result = run(GradeGoblin().run(ctx))
    assert ctx.summary["grade"] == "F (10/100)"
    observed = result.findings[0].observed
    assert "Content Security Policy: Not implemented (-25)" in observed
    assert "Redirection: Plain HTTP does not redirect (-20)" in observed
    assert "Bonuses not counted" in observed


@respx.mock
def test_plain_http_target_is_missing_its_redirect():
    site = "http://app.example.com/"
    respx.get(site).respond(200)
    ctx = make_ctx([make_page(site, source="landing")], target=site)
    result = run(GradeGoblin().run(ctx))
    assert "Redirection: Plain HTTP does not redirect (-20)" in result.findings[0].observed
