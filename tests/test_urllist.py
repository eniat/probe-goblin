from __future__ import annotations

import respx

from probegoblin.core.discovery import Discovery
from probegoblin.core.http_client import SafeClient, Scope
from probegoblin.core.registry import discover as goblins
from probegoblin.core.urllist import pick_urls
from tests.conftest import TARGET, fast_settings, run

HTML = "<html><head><title>{}</title></head><body><p>{}</p></body></html>"


def store_for(settings):
    async def go():
        async with SafeClient(settings, Scope.from_url(TARGET)) as client:
            return await Discovery(client, settings, TARGET).run()

    return run(go())


def test_only_the_targets_own_urls_are_used():
    settings = fast_settings(
        max_urls=2,
        url_list=[
            f"{TARGET}orders?id=1",
            f"{TARGET}orders?id=1#top",
            "https://app.example.com:443/help",
            f"{TARGET}about",
            "http://app.example.com/orders",
            "https://app.example.com:8443/orders",
            "https://other.example.org/x",
            f"{TARGET}img/logo.png",
            f"{TARGET}site.css?v=2",
            f"{TARGET}js/deep.js?v=1",
            f"{TARGET}logout",
            "not a url",
        ],
    )
    pick = pick_urls(settings, TARGET)
    assert pick.pages == [f"{TARGET}orders?id=1", f"{TARGET}help"]
    assert pick.scripts == [f"{TARGET}js/deep.js?v=1"]
    assert pick.unsafe == [f"{TARGET}logout"]
    assert (pick.other_hosts, pick.duplicates, pick.assets, pick.over_limit) == (3, 1, 2, 1)
    assert pick.invalid == 1 and pick.total == 12
    assert "2 of 12 URLs requested, 1 scanned as JavaScript" in pick.summary()
    assert "3 other host, port or scheme" in pick.summary()


@respx.mock
def test_listed_urls_join_the_page_store_with_the_right_class():
    pages = {
        "app/signin": HTML.format("Welcome", "x") + "<form><input type=password></form>",
        "user/settings": HTML.format("Settings", "mine"),
        "user/forgot": HTML.format("Forgot", "reset it"),
        "help": HTML.format("Help", "text"),
    }
    for path, body in pages.items():
        respx.get(f"{TARGET}{path}").respond(200, html=body)
    respx.get(f"{TARGET}rest/items").respond(200, json=[{"id": 1}])
    respx.get(f"{TARGET}data").respond(200, json={"a": 1})
    respx.get(f"{TARGET}js/deep.js").respond(
        200, text="var deep=1", headers={"Content-Type": "text/javascript"}
    )
    logout = respx.get(f"{TARGET}logout").respond(200)
    respx.get(TARGET).respond(200, html=HTML.format("Home", "home"))
    respx.route(host="app.example.com").respond(404)
    listed = [*pages, "rest/items", "data", "logout", "js/deep.js"]
    settings = fast_settings(cookie="s=1", url_list=[TARGET + p for p in listed])
    store = store_for(settings)
    tags = {url.removeprefix(TARGET): page.tags for url, page in store.pages.items()}
    assert tags["app/signin"] == {"login"}
    assert tags["user/settings"] == {"account"}
    assert tags["user/forgot"] == {"password_reset"}
    assert tags["rest/items"] == tags["data"] == {"api_docs"}
    assert tags["help"] == {"other"}
    assert [p.url for p in store.js] == [f"{TARGET}js/deep.js"]
    assert not logout.called and f"{TARGET}logout" in store.skipped
    sent = next(c.request for c in respx.calls if c.request.url.path == "/user/settings")
    assert sent.headers["cookie"] == "s=1"  # the session applies as it does to other pages


def test_both_options_are_in_the_estimate_and_fit_the_cap():
    from probegoblin.core.discovery import estimate_requests

    off, on = fast_settings(), fast_settings(endpoints=True)
    total = {
        name: estimate_requests(s, urls) + sum(g.estimate_requests(s) for g in goblins())
        for name, s, urls in (("off", off, 0), ("on", on, on.max_urls))
    }
    assert total["on"] - total["off"] == on.max_urls + on.max_endpoints
    assert total["on"] <= on.max_requests
