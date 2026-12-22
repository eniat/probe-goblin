"""--endpoints: one GET, without a session, to each endpoint LeakGoblin found in client code."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field

import httpx

from probegoblin.core.context import TargetContext
from probegoblin.core.http_client import RequestCapReachedError, TargetBlockedError
from probegoblin.core.models import Finding, Page, Status, Table
from probegoblin.core.registry import Goblin
from probegoblin.modules._errors import error_findings, one_per_title
from probegoblin.modules.api import as_json, error_keys, openapi_summary

# {id}, :id, ${id}, <id>, [id], %s, * and their percent-encoded forms
PLACEHOLDER = re.compile(r"[{}<>\[\]*]|\$|/:\w|%s|%d|%7B|%3C|%5B", re.I)
WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
MAX_FIELDS = 25
MAX_DEPTH = 3
SAMPLE = 20  # records read for their field names

# Field names worth raising: whole words, so emailAddress and user_role match, not "parole".
SENSITIVE = {
    "email",
    "password",
    "passwd",
    "pwd",
    "token",
    "role",
    "roles",
    "phone",
    "mobile",
    "address",
    "secret",
    "ssn",
    "dob",
    "birth",
    "birthday",
    "iban",
    "salary",
    "passport",
}
# Of those, the ones that matter in a configuration response too, where a support email or
# phone number is normal.
CREDENTIALS = {"password", "passwd", "pwd", "secret"}
CSRF = {"csrf", "xsrf"}  # an anti-CSRF token is meant for the page that asks for it
IDENTITY = {"id", "uuid", "guid", "email", "username", "login"}
CONFIG_WORDS = {
    "config",
    "configuration",
    "settings",
    "feature",
    "features",
    "flag",
    "flags",
    "i18n",
    "locale",
    "locales",
    "lang",
    "language",
    "languages",
    "translation",
    "translations",
    "version",
    "health",
    "status",
    "manifest",
}
NOT_RECORDS = {"error", "errors", "links", "_links"}


@dataclass
class Skip:
    endpoint: str
    reason: str


@dataclass
class Data:
    """What a JSON response holds: field names and a count, never values."""

    count: int
    fields: list[str]
    listed: bool  # a list of records, not one object

    @property
    def label(self) -> str:
        return f"{self.count} record{'' if self.count == 1 else 's'}" if self.listed else "1 object"


@dataclass
class Checked:
    findings: list[Finding] = field(default_factory=list)
    table: Table | None = None


def words(text: str) -> list[str]:
    """Lower-case words of a path or field name: resetPassword and reset-password both give
    reset and password."""
    return [w.lower() for w in WORDS.findall(text)]


def choose(ctx: TargetContext, endpoints: list[str]) -> tuple[list[str], list[Skip]]:
    """URLs to request, and what is left out with the reason."""
    settings = ctx.settings
    actions = {w.lower() for w in settings.endpoint_action_words}
    chosen: list[str] = []
    skipped: list[Skip] = []
    seen: set[str] = set()
    for endpoint in endpoints:
        if PLACEHOLDER.search(endpoint):
            skipped.append(Skip(endpoint, "placeholder in the path"))
            continue
        try:
            url = httpx.URL(ctx.target).join(endpoint).copy_with(fragment=None)
        except (httpx.InvalidURL, ValueError):
            skipped.append(Skip(endpoint, "not a valid URL"))
            continue
        if not ctx.client.scope.is_target(url):
            skipped.append(Skip(endpoint, "another host, port or scheme"))
            continue
        action = next((w for w in words(url.path) if w in actions), None)
        if action or settings.unsafe_url(url):
            word = action or next(w for w in settings.unsafe_url_words if w in str(url).lower())
            skipped.append(Skip(endpoint, f"may change data ({word!r})"))
            continue
        key = str(url).rstrip("/")
        if key in seen:
            skipped.append(Skip(endpoint, "same as another apart from a trailing slash"))
            continue
        seen.add(key)
        if len(chosen) >= settings.max_endpoints:
            skipped.append(Skip(endpoint, f"over max_endpoints ({settings.max_endpoints})"))
            continue
        chosen.append(str(url))
    return chosen, skipped


def stored(ctx: TargetContext, url: str) -> Page | None:
    """The page store's copy, when it was fetched without a session."""
    if ctx.settings.credentialed:
        return None
    pages = ctx.store.pages
    other = url[:-1] if url.endswith("/") else url + "/"
    page = pages.get(url) or pages.get(other)
    return page if page is not None and page.status is not None else None


def _field_names(records: list[dict]) -> list[str]:
    names: dict[str, None] = {}
    for record in records[:SAMPLE]:
        for key, value in record.items():
            names.setdefault(str(key))
            if isinstance(value, dict):
                for inner in value:
                    names.setdefault(f"{key}.{inner}")
    return list(names)


def read_data(data, depth: int = 0) -> Data | None:
    """The largest list of records in a JSON response, else a single object that identifies
    something (an id, email or username). None for settings, messages and empty lists."""
    if isinstance(data, list):
        records = [item for item in data if isinstance(item, dict)]
        return Data(len(records), _field_names(records), True) if records else None
    if not isinstance(data, dict) or depth > MAX_DEPTH:
        return None
    found: list[Data] = []
    for key, value in data.items():
        if str(key).lower() in NOT_RECORDS:
            continue
        inner = read_data(value, depth + 1)
        if inner is not None:
            found.append(inner)
    lists = [d for d in found if d.listed]
    if lists:
        return max(lists, key=lambda d: d.count)
    if any(key.lower().lstrip("_") in IDENTITY for key in map(str, data)):
        return Data(1, _field_names([data]), False)
    return found[0] if found else None


def sensitive_fields(fields: list[str], config: bool) -> list[str]:
    wanted = CREDENTIALS if config else SENSITIVE
    out = []
    for name in fields:
        parts = set(words(name.split(".")[-1]))
        if parts & wanted and not parts & CSRF:
            out.append(name)
    return out


def _size(page: Page) -> str:
    size = page.header("content-length")
    if size and size.isdigit() and not page.header("content-encoding"):
        return size
    return f"{len(page.body)}" + ("+" if page.truncated else "")


@dataclass
class Outcome:
    page: Page
    result: str
    data: Data | None = None
    sensitive: list[str] = field(default_factory=list)


def assess(page: Page) -> Outcome:
    status = page.status
    if status is None:
        return Outcome(page, page.error or "no response")
    if status in (401, 403):
        return Outcome(page, "refused without a session")
    if 300 <= status < 400:
        return Outcome(page, f"redirects to {page.header('location') or 'nowhere'}")
    if page.soft_404 or status == 404:
        return Outcome(page, "not found page")
    parsed = as_json(page)
    if status >= 400:
        return Outcome(page, "error")
    if parsed is None:
        json_type = page.content_type.endswith("json")
        cut = json_type and page.truncated
        return Outcome(page, "JSON over the read limit, not read" if cut else "not JSON")
    if openapi_summary(parsed):
        return Outcome(page, "API specification")
    data = read_data(parsed)
    if status != 200 or data is None:
        return Outcome(page, "JSON without records")
    config = bool(set(words(httpx.URL(page.url).path)) & CONFIG_WORDS)
    sensitive = sensitive_fields(data.fields, config)
    if config and not sensitive:
        return Outcome(page, f"public settings ({data.label})")
    return Outcome(page, f"returns data: {data.label}", data, sensitive)


async def check(goblin: Goblin, ctx: TargetContext, endpoints: list[str]) -> Checked:
    """Request the endpoints and report what they gave to a visitor who is not logged in."""
    chosen, skipped = choose(ctx, endpoints)
    pages: dict[str, Page] = {}
    fresh: list[str] = []
    for url in chosen:
        page = stored(ctx, url)
        if page is not None:
            pages[url] = page
        else:
            fresh.append(url)

    async def get(url: str) -> Page | str:
        try:
            return await ctx.fetch(url, goblin.name, omit_auth=True, follow_redirects=False)
        except RequestCapReachedError:
            return "request cap reached"
        except TargetBlockedError:
            return "stopped: target kept blocking requests"

    for url, got in zip(fresh, await asyncio.gather(*(get(u) for u in fresh)), strict=True):
        if isinstance(got, str):
            skipped.append(Skip(url, got))
        else:
            pages[url] = got
    outcomes = [assess(pages[url]) for url in chosen if url in pages]
    out = Checked()
    out.findings += _data_findings(goblin, ctx, outcomes)
    # Stored pages were already read by DisclosureGoblin and APIGoblin.
    new = [pages[url] for url in fresh if url in pages and pages[url].status is not None]
    errors = error_findings(goblin, ctx, [p for p in new if not p.soft_404], auth=False)
    traced = {f.affected_url for f in errors}
    errors += _verbose_errors(goblin, ctx, [p for p in new if p.url not in traced])
    out.findings += one_per_title(errors)
    shown = {f.affected_url: f.title for f in reversed(errors)}
    rows = [
        [
            httpx.URL(o.page.url).raw_path.decode(),
            str(o.page.status or "-"),
            o.page.content_type or "-",
            _size(o.page) if o.page.status else "-",
            o.result + (f": {shown[o.page.url]}" if o.page.url in shown else ""),
        ]
        for o in outcomes
    ]
    refused = sum(1 for o in outcomes if o.page.status in (401, 403))
    rows += [[s.endpoint, "-", "-", "-", f"not requested: {s.reason}"] for s in skipped]
    if rows:
        reused = len(outcomes) - len(new)
        out.table = Table(
            title="Endpoints requested without a session",
            columns=["Endpoint", "Status", "Content type", "Size", "Result"],
            rows=rows,
            caption=f"{len(new)} requested with no cookie or credential header"
            + (f", {reused} read from pages already fetched" if reused else "")
            + f", {len(skipped)} not requested. {refused} refused with 401 or 403, which is "
            "the right answer for an endpoint that needs a login.",
        )
    return out


def _data_findings(goblin: Goblin, ctx: TargetContext, outcomes: list[Outcome]) -> list[Finding]:
    out = []
    for wanted, title, status, why in (
        (
            True,
            "Sensitive fields returned without logging in",
            Status.LOW,
            "Anyone can read these records. The field names suggest personal data or "
            "credentials; the values were not checked and are not shown.",
        ),
        (
            False,
            "Data returned without logging in",
            Status.MANUAL_CHECK,
            "Anyone can read these records. That is fine for public data such as a product "
            "list, and broken access control for anything else.",
        ),
    ):
        hits = [o for o in outcomes if o.data is not None and bool(o.sensitive) == wanted]
        if not hits:
            continue
        lines = []
        for o in hits:
            assert o.data is not None
            fields = o.data.fields
            shown = ", ".join(fields[:MAX_FIELDS])
            if len(fields) > MAX_FIELDS:
                shown += f" and {len(fields) - MAX_FIELDS} more"
            line = f"{o.page.url}: {o.data.label}"
            if o.sensitive:
                line += f"\n  Sensitive: {', '.join(o.sensitive[:MAX_FIELDS])}"
            lines.append(f"{line}\n  Fields: {shown}")
        out.append(
            goblin.finding(
                title=title,
                status=status,
                affected_url=hits[0].page.url,
                observed="\n".join(lines),
                expected="401 or 403 for anything that is not meant to be public",
                why_it_matters=why,
                remediation="Require a session, and check that the user may see each record, on "
                "every endpoint that is not meant to be public.",
                reproduce=[ctx.curl(o.page.url, "-s", auth=False) for o in hits],
                manual_steps=[
                    "Read the response in Burp and decide whether it is meant to be public.",
                    "Repeat it as a low-privilege user and change any id in it, to check access "
                    "to other users' records.",
                ],
            )
        )
    return out


def _verbose_errors(goblin: Goblin, ctx: TargetContext, pages: list[Page]) -> list[Finding]:
    out = []
    for page in pages:
        data = as_json(page)
        keys = error_keys(data) if data is not None and page.status and page.status >= 400 else []
        if keys:
            out.append(
                goblin.finding(
                    title="Verbose API error body",
                    status=Status.LOW,
                    affected_url=page.url,
                    observed=f"Status {page.status}, JSON keys: {', '.join(sorted(set(keys)))}",
                    why_it_matters="Error responses include stack or exception detail.",
                    remediation="Return generic error bodies and log the detail server side.",
                    reproduce=[ctx.curl(page.url, "-s", auth=False) + " | head -c 600"],
                )
            )
    return out
