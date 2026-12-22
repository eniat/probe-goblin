from __future__ import annotations

from probegoblin.core import cookies as cookielib
from probegoblin.core.models import Status
from probegoblin.modules.cookies import OTHER_TITLE, SESSION_TITLE, CookieGoblin
from tests.conftest import TARGET, make_ctx, make_page, run


def scan(*set_cookies, url=TARGET, extra_pages=()):
    headers = [("Set-Cookie", value) for value in set_cookies]
    ctx = make_ctx([make_page(url, headers=headers, source="landing"), *extra_pages], target=url)
    return run(CookieGoblin().run(ctx)), ctx


def grouped(result, title):
    (found,) = [f for f in result.findings if f.title == title]
    return found


def titles(result, status):
    return {f.title for f in result.findings if f.status == status}


def test_parse_set_cookie():
    cookie = cookielib.parse_set_cookie(
        "sid=abc123; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax"
    )
    assert cookie.name == "sid" and cookie.value == "abc123"
    assert cookie.secure and cookie.httponly and cookie.samesite == "Lax"
    assert cookie.persistent and cookie.path == "/"
    assert cookielib.parse_set_cookie("garbage") is None


def test_purpose():
    assert cookielib.purpose("PHPSESSID") == cookielib.SESSION
    assert cookielib.purpose("JSESSIONID") == cookielib.SESSION
    assert cookielib.purpose("connect.sid") == cookielib.SESSION
    assert cookielib.purpose("XSRF-TOKEN") == cookielib.CSRF
    assert cookielib.purpose("_ga") == cookielib.ANALYTICS
    assert cookielib.purpose("AWSALB") == cookielib.INFRASTRUCTURE
    assert cookielib.purpose("lang") == cookielib.PREFERENCE
    assert cookielib.purpose("__Host-session") == cookielib.SESSION
    assert cookielib.purpose("banana") == cookielib.UNKNOWN


def test_insecure_session_cookie():
    result, ctx = scan("PHPSESSID=abcdef123456; Path=/")
    assert titles(result, Status.LOW) == {SESSION_TITLE}
    assert titles(result, Status.INFO) == set()
    found = grouped(result, SESSION_TITLE)
    assert "PHPSESSID: no Secure, no HttpOnly, no SameSite" in found.observed
    assert found.remediation.splitlines() == [
        "Add the Secure attribute.",
        "Add the HttpOnly attribute.",
        "Set SameSite=Lax or Strict explicitly.",
    ]
    assert len(found.reproduce) == 1
    assert ctx.shared["session_cookies"][0].name == "PHPSESSID"


def test_cookies_are_one_finding_for_session_and_one_for_the_rest():
    page = make_page(
        TARGET,
        source="landing",
        headers=[
            ("Set-Cookie", "PHPSESSID=abcdef123456; HttpOnly; SameSite=Lax"),
            ("Set-Cookie", "JSESSIONID=abcdef654321; Secure; SameSite=Lax"),
            ("Set-Cookie", "_ga=GA1.2.123"),
            ("Set-Cookie", "banana=yellow; Secure"),
        ],
    )
    result = run(CookieGoblin().run(make_ctx([page])))
    session, other = grouped(result, SESSION_TITLE), grouped(result, OTHER_TITLE)
    assert (session.status, other.status) == (Status.LOW, Status.INFO)
    assert "PHPSESSID: no Secure" in session.observed
    assert "JSESSIONID: no HttpOnly" in session.observed
    assert "_ga (analytics cookie): no Secure" in other.observed
    assert "banana (unknown cookie): no HttpOnly" in other.observed
    assert "PHPSESSID" not in other.observed and "_ga" not in session.observed
    # With several cookies, Fix says which one each line is for.
    assert "Add the Secure attribute. (PHPSESSID)" in session.remediation
    assert len(session.reproduce) == 2


def test_secret_value_redacted():
    result, _ = scan("PHPSESSID=abcdef123456; Path=/")
    for finding in result.findings:
        assert "abcdef123456" not in (finding.observed or "")


def test_analytics_cookie_is_not_an_issue():
    result, _ = scan("_ga=GA1.2.123; Max-Age=600")
    assert titles(result, Status.LOW) == set()
    assert "no Secure" in grouped(result, OTHER_TITLE).observed


def test_csrf_cookie_readable_by_script_is_fine():
    result, _ = scan("XSRF-TOKEN=abc; Secure; SameSite=Lax")
    assert titles(result, Status.LOW) == set() and titles(result, Status.INFO) == set()


def test_samesite_none_without_secure():
    result, _ = scan("sid=abc; HttpOnly; SameSite=None")
    found = grouped(result, SESSION_TITLE)
    assert found.status == Status.LOW and "SameSite=None without Secure" in found.observed
    result, _ = scan("theme=dark; HttpOnly; SameSite=None")
    found = grouped(result, OTHER_TITLE)
    assert found.status == Status.INFO and "SameSite=None without Secure" in found.observed


def test_prefix_rules():
    result, _ = scan("__Host-sid=abc; Secure; HttpOnly; Path=/app; SameSite=Lax")
    found = grouped(result, SESSION_TITLE)
    assert found.status == Status.LOW
    assert "breaks its prefix rules (Path is not /)" in found.observed
    result, _ = scan("__Secure-x=abc; HttpOnly; SameSite=Lax")
    found = grouped(result, OTHER_TITLE)
    assert found.status == Status.INFO and "breaks its prefix rules (no Secure)" in found.observed


def test_parent_domain_and_persistence():
    result, _ = scan(
        "sessionid=abc; Domain=.example.com; Secure; HttpOnly; SameSite=Lax; Max-Age=2592000"
    )
    found = grouped(result, SESSION_TITLE)
    assert found.status == Status.INFO
    assert "persistent (" in found.observed
    assert "scoped to the parent domain (.example.com)" in found.observed
    assert titles(result, Status.LOW) == set()


def test_duplicate_with_different_attributes():
    login = make_page(
        f"{TARGET}login", headers=[("Set-Cookie", "sid=zzz; Secure; HttpOnly; SameSite=Lax")]
    )
    result, _ = scan("sid=abc; Secure; HttpOnly; SameSite=Strict", extra_pages=[login])
    found = grouped(result, SESSION_TITLE)
    assert found.status == Status.INFO and "set with different attributes" in found.observed


def test_http_site_does_not_demand_secure():
    result, _ = scan("PHPSESSID=abc; HttpOnly; SameSite=Lax", url="http://app.example.com/")
    assert SESSION_TITLE not in titles(result, Status.LOW)


def test_manual_check_always_present_and_no_cookies():
    result, _ = scan()
    assert result.not_assessed_reason == "no cookies returned"
    manual = [f for f in result.findings if f.status == Status.MANUAL_CHECK]
    assert manual and manual[0].manual_steps and manual[0].reproduce


def test_cookies_on_redirect_hops_are_seen():
    from probegoblin.core.models import Hop

    page = make_page(TARGET, source="landing")
    page.chain.insert(
        0, Hop(url=f"{TARGET}start", status=302, headers=[("Set-Cookie", "JSESSIONID=x1y2z3")])
    )
    ctx = make_ctx([page])
    result = run(CookieGoblin().run(ctx))
    assert any(row[0] == "JSESSIONID" for row in result.tables[0].rows)


def test_remember_me_on_login_form_is_low():
    login = make_page(
        f"{TARGET}login",
        body=(
            "<form method=post><input name=user><input type=password name=pass>"
            '<input type=checkbox name="remember" id="rm"><label for="rm">Keep me signed in'
            "</label></form>"
        ),
    )
    result, _ = scan("sid=abcdef123456; Secure; HttpOnly; SameSite=Lax", extra_pages=[login])
    hit = [f for f in result.findings if f.title == "Remember me option on login form"]
    assert hit and hit[0].status == Status.LOW and hit[0].affected_url == f"{TARGET}login"
    assert hit[0].observed == (
        "Checkbox remember rm labelled 'Keep me signed in' on a form with a password field"
    )


def test_remember_me_needs_a_password_form():
    newsletter = make_page(
        f"{TARGET}news",
        body="<form><input name=email><input type=checkbox name=remember_me>Remember me</form>",
    )
    result, _ = scan("sid=abcdef123456; Secure; HttpOnly", extra_pages=[newsletter])
    assert "Remember me option on login form" not in titles(result, Status.LOW)


def test_logout_invalidation_is_a_manual_step():
    result, _ = scan("sid=abcdef123456; Secure; HttpOnly")
    manual = [f for f in result.findings if f.status == Status.MANUAL_CHECK][0]
    assert any("not invalidated on logout" in step for step in manual.manual_steps)


def test_password_autocomplete_is_info_unless_turned_off():
    login = make_page(
        f"{TARGET}login",
        body=(
            "<form method=post><input name=user><input type=password name=pass></form>"
            '<form autocomplete="off"><input type=password name=pin></form>'
            '<form><input type=password name=new autocomplete="new-password"></form>'
            '<form><input type=password name=current autocomplete="current-password"></form>'
        ),
    )
    result, _ = scan("sid=abcdef123456; Secure; HttpOnly", extra_pages=[login])
    hit = [f for f in result.findings if f.title == "Password field allows autocomplete"]
    assert len(hit) == 1 and hit[0].status == Status.INFO
    assert hit[0].observed.splitlines() == [
        "Password field pass: no autocomplete",
        'Password field current: autocomplete="current-password"',
    ]


def test_session_token_in_url_is_medium_and_masked():
    page = make_page(
        f"{TARGET}shop",
        body=(
            '<a href="/cart;jsessionid=A1B2C3D4E5F6A7B8">cart</a>'
            '<a href="/x?sid=12">short sid is not a session</a>'
            '<a href="https://other.example.org/?PHPSESSID=abcdefabcdef">other site</a>'
            '<script src="/socket.io/?EIO=4&transport=polling&sid=7wF0abcdefghijklmnop">'
            "</script>"
        ),
    )
    result, _ = scan("sid=abcdef123456; Secure; HttpOnly", extra_pages=[page])
    hit = [f for f in result.findings if f.title == "Session token in URL"]
    assert len(hit) == 1 and hit[0].status == Status.MEDIUM
    assert hit[0].observed == f"jsessionid=A1B2...(16 chars) in link on {TARGET}shop"
    assert "A1B2C3D4E5F6A7B8" not in hit[0].observed
