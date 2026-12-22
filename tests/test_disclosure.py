from __future__ import annotations

import json

import pytest
import respx

from probegoblin.core.models import Status
from probegoblin.modules.disclosure import DisclosureGoblin
from probegoblin.modules.robots import INTERESTING, RobotsGoblin
from tests.conftest import TARGET, fast_settings, make_ctx, make_page, run

TEXT = {"Content-Type": "text/plain"}
OCTETS = {"Content-Type": "application/octet-stream"}
RAISED = (Status.CRITICAL, Status.HIGH, Status.MEDIUM, Status.LOW, Status.MANUAL_CHECK)


def disclosure(routes=None, pages=(), settings=None):
    """Run DisclosureGoblin with these paths answered, everything else a 404."""
    for path, kwargs in (routes or {}).items():
        respx.get(f"{TARGET.rstrip('/')}{path}").respond(200, **kwargs)
    respx.route(host="app.example.com").respond(404)
    ctx = make_ctx([make_page(TARGET, source="landing"), *pages], settings or fast_settings())
    return run(DisclosureGoblin().run(ctx))


def found(result):
    return {f.title: f for f in result.findings if f.status in RAISED}


# Error page rules


@respx.mock
def test_express_directory_listing():
    page = make_page(f"{TARGET}ftp", body="<html><title>listing directory /ftp</title></html>")
    hit = found(disclosure(pages=[page]))["Directory listing enabled"]
    assert hit.status == Status.LOW and "listing directory" in hit.reproduce[0]


@pytest.mark.parametrize(
    "body",
    [
        "<title>Our listing</title><p>See the full listing of directory services below.</p>",
        "<title>Business listing directory</title><h1>Directory</h1>",
        "<title>Listing directory of members</title>",
    ],
)
@respx.mock
def test_a_page_about_listings_is_not_a_directory_listing(body):
    assert "Directory listing enabled" not in found(
        disclosure(pages=[make_page(f"{TARGET}about", body=body)])
    )


@pytest.mark.parametrize(
    "line",
    [
        "<li> &nbsp; &nbsp;at /app/build/server.js:18:18</li>",
        "<li> &nbsp; &nbsp;at Layer.handle [as handle_request] (/app/node_modules/x.js:95:5)</li>",
        "Error: x<br> &nbsp; &nbsp;at name (/path/file.js:1:2)",
        "Error: x\n    at Object.&lt;anonymous&gt; (/srv/app.mjs:3:9)",
        "Error: x\n    at async run (C:\\Program Files\\app\\index.js:1:2)",
        '{"stack":"Error: x\\n    at handler (/srv/app.js:10:4)"}',
    ],
)
@respx.mock
def test_node_stack_trace_formats(line):
    page = make_page(f"{TARGET}orders", status=500, body=f"<html><body>{line}</body></html>")
    assert "Node.js stack trace" in found(disclosure(pages=[page]))


@respx.mock
def test_text_that_mentions_a_script_is_not_a_stack_trace():
    body = "<li>Look at /static/app.js for the source</li><li>Open at 10:30:15</li>"
    page = make_page(f"{TARGET}help", body=body)
    assert "Node.js stack trace" not in found(disclosure(pages=[page]))


@respx.mock
def test_api_error_pages_are_read_but_api_documentation_is_not():
    trace = "<ul><li> &nbsp; &nbsp;at /app/server.js:18:18</li></ul>"
    api = make_page(f"{TARGET}api", status=500, body=trace)
    v1 = make_page(f"{TARGET}api/v1", status=500, body=trace)
    docs = make_page(f"{TARGET}api-docs", body=trace)
    result = disclosure(pages=[api, v1, docs])
    hits = [f for f in result.findings if f.title == "Node.js stack trace"]
    assert len(hits) == 1  # one finding for the same problem on several pages
    assert hits[0].affected_url == f"{TARGET}api"
    assert f"Also on: {TARGET}api/v1" in hits[0].observed and "api-docs" not in hits[0].observed


@respx.mock
def test_malformed_url_shows_a_debug_page():
    respx.get(f"{TARGET}%c0").respond(
        400, html="<h1>URIError</h1><li> &nbsp; &nbsp;at decode_param (/app/router.js:172:12)</li>"
    )
    hit = found(disclosure())["Node.js stack trace"]
    assert hit.affected_url == f"{TARGET}%c0"
    assert sum(c.request.url.raw_path == b"/%c0" for c in respx.calls) == 1


@respx.mock
def test_malformed_url_with_a_plain_error_page_raises_nothing():
    respx.get(f"{TARGET}%c0").respond(400, html="<html><h1>400 Bad Request</h1>nginx</html>")
    assert found(disclosure()) == {}


# Extra paths

SVN = b"SQLite format 3\x00" + b"\x10\x00\x01\x01" * 8
PPROF = (
    "<html><head><title>/debug/pprof/</title></head><body>/debug/pprof/<table>"
    "<tr><td>5</td><td><a href='goroutine?debug=1'>goroutine</a></td></tr>"
    "<tr><td>2</td><td><a href='heap?debug=1'>heap</a></td></tr></table></body></html>"
)
LOCK = json.dumps(
    {"_readme": ["This file locks"], "content-hash": "ab", "packages": [{"name": "a/b"}] * 9000}
)
PACKAGE = json.dumps({"name": "shop", "version": "1.2.0", "dependencies": {"express": "4"}})
COMPOSE = "version: '3'\nservices:\n  db:\n    image: postgres:13\n    ports:\n      - 5432:5432\n"


@pytest.mark.parametrize(
    ("path", "kwargs", "title", "level"),
    [
        (
            "/metrics",
            {"text": "# HELP http_requests_total Requests\n# TYPE x counter\nx 1", "headers": TEXT},
            "Prometheus metrics exposed",
            Status.LOW,
        ),
        ("/.svn/wc.db", {"content": SVN}, "Subversion repository exposed", Status.MEDIUM),
        (
            "/.hg/requires",
            {"text": "dotencode\nfncache\ngeneraldelta\nrevlogv1\nstore\n", "headers": TEXT},
            "Mercurial repository exposed",
            Status.MEDIUM,
        ),
        ("/debug/pprof/", {"html": PPROF}, "Go pprof debug endpoint exposed", Status.MEDIUM),
        ("/composer.lock", {"text": LOCK, "headers": OCTETS}, "composer.lock exposed", Status.LOW),
        ("/package.json", {"text": PACKAGE}, "package.json exposed", Status.LOW),
        (
            "/docker-compose.yml",
            {"text": COMPOSE, "headers": TEXT},
            "docker-compose.yml exposed",
            Status.MEDIUM,
        ),
        (
            "/Dockerfile",
            {"text": "# app\nFROM node:18-alpine\nRUN npm ci\n", "headers": OCTETS},
            "Dockerfile exposed",
            Status.LOW,
        ),
    ],
)
@respx.mock
def test_extra_paths_confirmed_by_content(path, kwargs, title, level):
    result = disclosure({path: kwargs})
    assert {t: f.status for t, f in found(result).items()} == {title: level}


@respx.mock
def test_extra_paths_with_other_content_are_not_raised():
    routes = {
        "/metrics": {"html": "<h1>Metrics</h1><p># HELP us improve</p>"},
        "/.svn/wc.db": {"text": "not found", "headers": TEXT},
        "/.hg/requires": {"text": "store\nplease log in to continue\n", "headers": TEXT},
        "/debug/pprof/": {"html": "<h1>Welcome</h1>"},
        "/composer.lock": {"json": {"message": "no such route"}},
        "/package.json": {"json": {"name": "shop"}},
        "/docker-compose.yml": {"text": "services: none", "headers": TEXT},
        "/Dockerfile": {"text": "FROM the team, with love", "headers": TEXT},
    }
    assert found(disclosure(routes)) == {}


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ("      POSTGRES_PASSWORD: hunter2-prod", "hunter2-prod"),
        ("      - API_KEY=abcdef0123456789", "abcdef0123456789"),
        ("      DATABASE_URL: postgres://app:tr0ub4dor@db/app", "tr0ub4dor"),
        ("      MYSQL_ROOT_PASSWORD: root", "root"),
    ],
)
@respx.mock
def test_docker_compose_with_a_password_is_high_and_masked(line, secret):
    body = COMPOSE + "    environment:\n" + line + "\n"
    hit = found(disclosure({"/docker-compose.yml": {"text": body, "headers": TEXT}}))
    finding = hit["docker-compose.yml exposed"]
    assert finding.status == Status.HIGH and "chars)" in finding.observed
    assert secret not in finding.observed.replace("mysql", "")


@pytest.mark.parametrize(
    "line",
    [
        "      POSTGRES_PASSWORD: ${DB_PASSWORD}",
        "      POSTGRES_PASSWORD_FILE: /run/secrets/db",
        "      MYSQL_ALLOW_EMPTY_PASSWORD: 'yes'",
        "      TOKEN_EXPIRY: 3600",
    ],
)
@respx.mock
def test_docker_compose_without_a_written_password_stays_medium(line):
    body = COMPOSE + "    environment:\n" + line + "\nsecrets:\n  db_password:\n    file: ./x\n"
    hit = found(disclosure({"/docker-compose.yml": {"text": body, "headers": TEXT}}))
    assert hit["docker-compose.yml exposed"].status == Status.MEDIUM


@respx.mock
def test_a_catch_all_app_raises_none_of_the_paths():
    shell = "<html><title>App</title><body>app</body></html>"
    respx.route(host="app.example.com").respond(200, html=shell)
    baseline = make_page(f"{TARGET}pg-1a2b3c", body=shell, source="baseline")
    ctx = make_ctx([make_page(TARGET, source="landing", body=shell), baseline])
    ctx.store.baselines = [baseline]
    assert found(run(DisclosureGoblin().run(ctx))) == {}


# robots.txt names


@pytest.mark.parametrize(
    "path", ["/ftp", "/ftp/", "/logs/", "/access_log", "/db-dump", "/export", "/data/exports.zip"]
)
def test_robots_sensitive_names(path):
    robots = make_page(f"{TARGET}robots.txt", headers=[("Content-Type", "text/plain")], body="x")
    ctx = make_ctx([make_page(TARGET, source="landing"), robots])
    ctx.store.robots = robots
    ctx.store.robots_entries = [f"Disallow: {path}"]
    titles = {f.title for f in run(RobotsGoblin().run(ctx)).findings}
    assert "Interesting robots.txt entries" in titles


@pytest.mark.parametrize(
    "path", ["/blog/", "/login", "/catalogue", "/logo.svg", "/exporters", "/softphones", "/cart"]
)
def test_robots_normal_words(path):
    assert not INTERESTING.search(path)
