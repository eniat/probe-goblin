from __future__ import annotations

import httpx
import pytest
import respx

from probegoblin.core.models import Status
from probegoblin.modules import _endpoints
from probegoblin.modules.leaks import LeakGoblin
from tests.conftest import TARGET, fast_settings, make_ctx, make_page, run

STACK = (
    "<html><body><h1>Error</h1><ul><li> &nbsp; &nbsp;at /app/build/server.js:18:18</li></ul></html>"
)


def js_ctx(paths, settings=None):
    """A target whose script refers to these endpoints."""
    code = "".join(f'fetch("{p}");' for p in paths)
    script = make_page(
        f"{TARGET}app.js", headers=[("Content-Type", "text/javascript")], body=code, source="js"
    )
    landing = make_page(TARGET, source="landing", body="<html><title>Home</title></html>")
    ctx = make_ctx([landing, script], settings or fast_settings(endpoints=True))
    ctx.store.js = [script]
    return ctx


def table(result, title="Endpoints requested without a session"):
    return next(t for t in result.tables if t.title == title)


def results(result):
    return {row[0]: row[4] for row in table(result).rows}


def titles(result, *statuses):
    return {f.title for f in result.findings if f.status in statuses}


@respx.mock
def test_off_by_default_nothing_is_requested():
    ctx = js_ctx(["/api/users"], fast_settings())
    result = run(LeakGoblin().run(ctx))
    assert not respx.calls
    assert [t.title for t in result.tables] == [
        "Endpoints referenced in JavaScript and HTML (not requested)"
    ]


@respx.mock
def test_sent_without_any_credentials():
    respx.get(f"{TARGET}api/users").respond(200, json=[])
    settings = fast_settings(
        endpoints=True,
        cookie="session=secret",
        headers={"Authorization": "Bearer x", "X-Api-Key": "k"},
        extra_headers={"X-Engagement": "abc", "authorization": "Basic y"},
    )
    result = run(LeakGoblin().run(js_ctx(["/api/users"], settings)))
    (call,) = respx.calls
    for name in ("cookie", "authorization", "x-api-key"):
        assert name not in call.request.headers
    assert call.request.headers["x-engagement"] == "abc" and call.request.method == "GET"
    assert "Endpoints referenced in JavaScript and HTML" in [t.title for t in result.tables]


@respx.mock
def test_what_is_skipped_and_why():
    route = respx.route(host="app.example.com").respond(404)
    paths = [
        "/api/users/{id}",
        "/api/users/:id",
        "/api/items/${item}",
        "/api/items",
        "/api/items/",
        "/api/payments",
        "/api/payNow",
        "/api/orders/cancel",
        "/api/user/reset-password",
        "/api/session/delete",
        "https://app.example.com:8443/api/other",
    ]
    result = run(LeakGoblin().run(js_ctx(paths)))
    said = results(result)
    assert sorted(c.request.url.path for c in route.calls) == ["/api/items", "/api/payments"]
    for path in ("/api/users/{id}", "/api/users/:id", "/api/items/${item}"):
        assert said[path] == "not requested: placeholder in the path"
    assert said["/api/payNow"] == "not requested: may change data ('pay')"
    assert "cancel" in said["/api/orders/cancel"] and "reset" in said["/api/user/reset-password"]
    assert "delete" in said["/api/session/delete"]
    assert "trailing slash" in said["/api/items/"]
    assert "another host" in said["https://app.example.com:8443/api/other"]


@respx.mock
def test_the_limit_and_the_request_cap():
    route = respx.route(host="app.example.com").respond(404)
    settings = fast_settings(endpoints=True, max_endpoints=3)
    result = run(LeakGoblin().run(js_ctx([f"/api/a{n}" for n in range(5)], settings)))
    assert route.call_count == 3
    assert list(results(result).values()).count("not requested: over max_endpoints (3)") == 2
    route.calls.reset()
    settings = fast_settings(endpoints=True, max_requests=1, concurrency=1)
    result = run(LeakGoblin().run(js_ctx(["/api/a", "/api/b"], settings)))
    assert "not requested: request cap reached" in results(result).values()  # nothing is lost


@respx.mock
def test_pages_already_fetched_are_reused_unless_a_session_was_sent():
    route = respx.get(f"{TARGET}api/items").respond(200, json=[{"id": 1}])
    stored = make_page(
        f"{TARGET}api/items/", headers=[("Content-Type", "application/json")], body='[{"id": 1}]'
    )
    ctx = js_ctx(["/api/items"])
    ctx.store.pages[stored.url] = stored
    result = run(LeakGoblin().run(ctx))
    assert not route.called and "Data returned without logging in" in titles(
        result, Status.MANUAL_CHECK
    )
    ctx = js_ctx(["/api/items"], fast_settings(endpoints=True, cookie="s=1"))
    ctx.store.pages[stored.url] = stored
    run(LeakGoblin().run(ctx))
    assert route.call_count == 1


@respx.mock
def test_data_findings_show_names_and_counts_never_values():
    respx.get(f"{TARGET}api/products").respond(
        200, json={"status": "ok", "data": [{"id": 1, "name": "Lamp"}, {"id": 2, "price": 9}]}
    )
    respx.get(f"{TARGET}api/users").respond(
        200,
        json=[{"id": 1, "emailAddress": "ann@example.net", "profile": {"phoneNumber": "0700"}}],
    )
    respx.get(f"{TARGET}api/private").respond(401)
    respx.get(f"{TARGET}api/admin").respond(403)
    ctx = js_ctx(["/api/products", "/api/users", "/api/private", "/api/admin"])
    result = run(LeakGoblin().run(ctx))
    low = next(f for f in result.findings if f.status == Status.LOW)
    assert low.title == "Sensitive fields returned without logging in"
    assert "Sensitive: emailAddress, profile.phoneNumber" in low.observed
    assert "ann@example.net" not in low.observed and "0700" not in low.observed
    assert "<cookie>" not in low.reproduce[0]
    manual = next(f for f in result.findings if f.title == "Data returned without logging in")
    assert manual.status == Status.MANUAL_CHECK
    assert f"{TARGET}api/products: 2 records" in manual.observed and "Lamp" not in manual.observed
    # A refusal is the right answer: counted, never raised.
    assert "2 refused with 401 or 403" in table(result).caption
    assert not any("private" in f.affected_url for f in result.findings)


@pytest.mark.parametrize(
    "body",
    [
        {"apiUrl": "https://api.example.com", "theme": "dark", "supportEmail": "a@example.com"},
        {"features": [{"name": "new-ui", "enabled": True}], "locales": [{"code": "en"}]},
        {"version": "1.2.3", "status": "ok"},
    ],
)
@respx.mock
def test_a_public_json_config_endpoint_is_not_raised(body):
    respx.get(f"{TARGET}api/config").respond(200, json=body)
    result = run(LeakGoblin().run(js_ctx(["/api/config"])))
    assert not titles(result, Status.LOW, Status.MANUAL_CHECK, Status.MEDIUM)


@respx.mock
def test_a_catch_all_app_is_not_raised():
    """Every path gives 200 with the same body, HTML or JSON."""
    for body, kind in (("<html><title>App</title>x</html>", "text/html"), ('[{"id":1}]', "json")):
        headers = [("Content-Type", kind if "/" in kind else "application/json")]
        ctx = js_ctx(["/api/users"])
        ctx.store.baselines = [
            make_page(f"{TARGET}pg-1a2b3c", headers=headers, body=body, source="baseline")
        ]
        respx.get(f"{TARGET}api/users").mock(
            return_value=httpx.Response(200, headers=dict(headers), text=body)
        )
        result = run(LeakGoblin().run(ctx))
        assert not titles(result, Status.LOW, Status.MANUAL_CHECK)
        assert results(result)["/api/users"] == "not found page"


@respx.mock
def test_stack_traces_are_one_finding():
    for path in ("api/a", "api/b"):
        respx.get(f"{TARGET}{path}").respond(500, html=STACK)
    respx.get(f"{TARGET}api/c").respond(500, json={"error": {"stack": "Error: x"}})
    result = run(LeakGoblin().run(js_ctx(["/api/a", "/api/b", "/api/c"])))
    trace = [f for f in result.findings if f.title == "Node.js stack trace"]
    assert len(trace) == 1 and f"Also on: {TARGET}api/b" in trace[0].observed
    assert "Verbose API error body" in titles(result, Status.LOW)
    assert results(result)["/api/a"] == "error: Node.js stack trace"


def test_reading_data():
    read = _endpoints.read_data
    assert read({"errors": [{"message": "x"}]}) is None
    assert read([]) is None and read({"data": []}) is None and read(["a", "b"]) is None
    assert read({"user": {"id": 1, "role": "admin"}}).fields == ["id", "role"]
    assert _endpoints.sensitive_fields(["csrfToken", "accessToken", "parole"], False) == [
        "accessToken"
    ]
