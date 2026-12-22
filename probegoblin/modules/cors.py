"""CORSGoblin: origin validation on the landing page and API paths."""

from __future__ import annotations

from dataclasses import dataclass

from probegoblin.core.context import TargetContext
from probegoblin.core.models import Finding, ModuleResult, Page, Status
from probegoblin.core.registry import Goblin

MAX_URLS = 5
# What a URL accepts, worst first, and the finding it belongs to. A URL that reflects any origin
# also accepts the others, so it is raised once, for that.
ANY, NULL, CRAFTED = "any origin", "null origin", "crafted domain"
TITLES = {
    ANY: "CORS reflects any origin",
    NULL: "CORS accepts the null origin",
    CRAFTED: "CORS origin check can be bypassed with a crafted domain",
}
REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"
MANUAL = (
    "Repeat the reflected request with a valid session cookie against an authenticated API "
    "endpoint and confirm whether sensitive data is returned with the reflected origin."
)
# Credentialed CORS starts at MEDIUM because ProbeGoblin does not look at what the response holds.
RAISE_TO_HIGH = (
    "Raise to HIGH if the response carries personal, account or other sensitive data, or "
    "returns tokens that act on the user's behalf."
)


@dataclass
class Probe:
    label: str
    origin: str


def probes(host: str) -> list[Probe]:
    return [
        Probe("any origin", "https://probegoblin.invalid"),
        Probe("null origin", "null"),
        Probe("prefix match", f"https://{host}.probegoblin.invalid"),
        Probe("suffix match", f"https://probegoblin{host}"),
    ]


@dataclass
class Outcome:
    probe: Probe
    status: int | None
    acao: str | None
    credentials: bool
    vary_origin: bool

    @property
    def reflected(self) -> bool:
        return self.acao is not None and self.acao == self.probe.origin

    @property
    def wildcard(self) -> bool:
        return self.acao == "*"


def outcome(probe: Probe, page: Page) -> Outcome:
    vary = ",".join(page.header_all("vary")).lower()
    return Outcome(
        probe=probe,
        status=page.status,
        acao=(page.header("access-control-allow-origin") or "").strip() or None,
        credentials=(page.header("access-control-allow-credentials") or "").strip().lower()
        == "true",
        vary_origin="origin" in [v.strip() for v in vary.split(",")] or vary.strip() == "*",
    )


class CORSGoblin(Goblin):
    name = "CORSGoblin"
    flag = "cors"
    prefix = "COR"
    order = 70
    description = "Origin reflection, null origin, wildcard and credentials on landing and API"

    def estimate_requests(self, settings) -> int:
        return MAX_URLS * 4

    def urls(self, ctx: TargetContext) -> list[str]:
        urls = [ctx.landing.final_url or ctx.landing.url]
        api_paths = set(ctx.settings.api_paths)
        for page in ctx.store.all_pages():
            path = page.url.removeprefix(ctx.target.rstrip("/"))
            api = "api_docs" in page.tags or path in api_paths or page.content_type.endswith("json")
            if api and page.ok:
                url = page.final_url or page.url
                if url not in urls:
                    urls.append(url)
        return urls[:MAX_URLS]

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        seen: dict[str, list[Outcome]] = {}
        for url in self.urls(ctx):
            outcomes = []
            default = 443 if ctx.https else 80
            netloc = ctx.host if ctx.port == default else f"{ctx.host}:{ctx.port}"
            for probe in probes(netloc):
                page = await ctx.fetch(
                    url, self.name, headers={"Origin": probe.origin}, follow_redirects=False
                )
                if page.status is not None:
                    outcomes.append(outcome(probe, page))
            if outcomes:
                seen[url] = outcomes
            else:
                result.findings.append(self.not_assessed(url, "CORS probes", "no response"))
        result.findings.extend(self._assess(ctx, seen))
        return result

    def _reproduce(self, ctx: TargetContext, url: str, origin: str) -> list[str]:
        return [
            ctx.curl(url, "-s", "-o /dev/null", "-D -", f"-H 'Origin: {origin}'")
            + " | grep -i '^access-control-'"
        ]

    def _assess(self, ctx: TargetContext, seen: dict[str, list[Outcome]]) -> list[Finding]:
        """One finding per kind of problem, listing the URLs, as one CORS rule usually covers
        the whole site."""
        out: list[Finding] = []
        kinds: dict[str, dict[str, list[Outcome]]] = {}  # kind -> URL -> what it accepted
        for url, outcomes in seen.items():
            reflected = [o for o in outcomes if o.reflected]
            labels = {o.probe.label for o in reflected}
            if ANY in labels:
                kinds.setdefault(ANY, {})[url] = [
                    o for o in reflected if o.probe.label in (ANY, NULL)
                ]
                continue
            null = [o for o in reflected if o.probe.label == NULL]
            if null:
                kinds.setdefault(NULL, {})[url] = null
            crafted = [o for o in reflected if o.probe.label in ("prefix match", "suffix match")]
            if crafted:
                kinds.setdefault(CRAFTED, {})[url] = crafted
        for kind in TITLES:
            if kind in kinds:
                out.append(self._reflected(ctx, kind, kinds[kind]))
        wildcard = {
            url: [o for o in outcomes if o.wildcard]
            for url, outcomes in seen.items()
            if any(o.wildcard for o in outcomes)
        }
        if wildcard:
            first, creds = next(iter(wildcard)), any(
                o.credentials for outcomes in wildcard.values() for o in outcomes
            )
            out.append(
                self.finding(
                    title="CORS allows any origin (wildcard)",
                    status=Status.INFO,
                    affected_url=first,
                    observed="Access-Control-Allow-Origin: *"
                    + (" with Access-Control-Allow-Credentials: true" if creds else "")
                    + (f"\nOn: {', '.join(wildcard)}" if len(wildcard) > 1 else ""),
                    why_it_matters=(
                        "Any site can read anonymous responses."
                        + (
                            " Browsers refuse credentials with a wildcard, so cookies are not "
                            "sent."
                            if creds
                            else ""
                        )
                    ),
                    remediation="Use an allowlist if the responses are not meant to be public.",
                    reproduce=self._reproduce(ctx, first, wildcard[first][0].probe.origin),
                    references=[REF],
                )
            )
        changed = {u: o for u, o in seen.items() if len({x.status for x in o}) > 1}
        if changed:
            first = next(iter(changed))
            out.append(
                self.finding(
                    title="Response status changes with the Origin header",
                    status=Status.OBSERVATION,
                    affected_url=first,
                    observed="\n".join(
                        f"{url}: " + ", ".join(f"{o.probe.label}: {o.status}" for o in outcomes)
                        for url, outcomes in changed.items()
                    ),
                    why_it_matters="The server treats origins differently; worth a closer look.",
                    reproduce=self._reproduce(ctx, first, changed[first][0].probe.origin),
                )
            )
        raised = {*changed, *wildcard, *(url for urls in kinds.values() for url in urls)}
        for url in seen:
            if url not in raised:
                out.append(
                    self.finding(
                        title="CORS origin validation",
                        status=Status.OK,
                        affected_url=url,
                        observed="No probe origin was accepted",
                        why_it_matters="Check passed.",
                    )
                )
        return out

    def _reflected(self, ctx: TargetContext, kind: str, urls: dict[str, list[Outcome]]) -> Finding:
        landing = ctx.landing.final_url or ctx.landing.url
        with_creds = [url for url, seen in urls.items() if any(o.credentials for o in seen)]
        creds = bool(with_creds)
        anonymous = Status.LOW if landing in urls else Status.MANUAL_CHECK
        status = Status.MEDIUM if creds else anonymous
        first = with_creds[0] if creds else next(iter(urls))
        same: dict[str, list[str]] = {}  # what was accepted -> URLs
        for url, seen in urls.items():
            lines = []
            for o in seen:
                allowed = (
                    "Access-Control-Allow-Credentials: true" if o.credentials else "no credentials"
                )
                lines.append(f"Origin: {o.probe.origin} -> ACAO: {o.acao} ({allowed})")
            same.setdefault("\n".join(lines), []).append(url)
        observed = [f"On {', '.join(where)}\n{lines}" for lines, where in same.items()]
        no_vary = [url for url, seen in urls.items() if any(not o.vary_origin for o in seen)]
        if no_vary:
            where = "" if len(no_vary) == len(urls) else f" on {', '.join(no_vary)}"
            observed.append(f"No Vary: Origin{where}")
        title = TITLES[kind]
        if kind == CRAFTED:
            why = (
                "The origin is matched with a starts-with, ends-with or contains check, so an "
                "attacker-registered domain passes."
                + (f" Credentials are allowed. {RAISE_TO_HIGH}" if creds else "")
            )
            fix = "Compare the full origin against an exact allowlist."
        else:
            title += " with credentials" if creds else ""
            why = (
                "Any site can make credentialed requests and read the response, so data "
                "available to a logged-in user can be read cross-origin. " + RAISE_TO_HIGH
                if creds
                else "Any site can read responses, but without credentials only data available "
                "anonymously is exposed."
            )
            if kind == NULL:
                why += " Sandboxed iframes and some redirects send Origin: null."
            fix = "Validate Origin against an exact allowlist of trusted origins."
        if no_vary:
            why += (
                "\nWithout Vary: Origin, a shared cache may serve a response with one origin's "
                "CORS headers to another origin."
            )
            fix += (
                "\nAdd Vary: Origin to responses that set Access-Control-Allow-Origin per request."
            )
        example = next((o for o in urls[first] if o.credentials), urls[first][0])
        return self.finding(
            title=title,
            status=status,
            affected_url=first,
            observed="\n".join(observed),
            expected="Only trusted origins in Access-Control-Allow-Origin",
            why_it_matters=why,
            remediation=fix,
            reproduce=self._reproduce(ctx, first, example.probe.origin),
            manual_steps=[MANUAL],
            references=[REF],
        )
