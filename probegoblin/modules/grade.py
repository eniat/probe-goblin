"""GradeGoblin: one header grade per target, scored the way Mozilla's HTTP Observatory does.

Scores, grade boundaries and the extra-credit rule follow the published Observatory grader
(@mdn/mdn-http-observatory 1.4.8, src/grader/charts.js and src/scanner). HSTS preloading and
certificate validity are not checked here, so their results never apply."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from probegoblin.core import cookies as cookielib
from probegoblin.core import csp
from probegoblin.core.context import TargetContext
from probegoblin.core.http_client import PURPOSE_HTTP_CHECK
from probegoblin.core.models import ModuleResult, Page, Status, Table
from probegoblin.core.registry import Goblin

MINIMUM_SCORE_FOR_EXTRA_CREDIT = 90
GRADES = [
    (100, "A+"),
    (90, "A"),
    (85, "A-"),
    (80, "B+"),
    (70, "B"),
    (65, "B-"),
    (60, "C+"),
    (50, "C"),
    (45, "C-"),
    (40, "D+"),
    (30, "D"),
    (25, "D-"),
    (0, "F"),
]
CORS_ORIGIN = "https://probegoblin-grade.invalid"
SIX_MONTHS = 15552000  # the Observatory's own threshold
DANGEROUSLY_BROAD = {"ftp:", "http:", "https:", "*", "http://*", "http://*.*", "https://*"}
DANGEROUSLY_BROAD |= {"https://*.*"}
UNSAFE_INLINE = {"'unsafe-inline'", "data:"}
PRIVATE_REFERRER = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
UNSAFE_REFERRER = {"origin", "origin-when-cross-origin", "unsafe-url", "no-referrer-when-downgrade"}


def grade_for(score: int) -> str:
    score = max(score, 0)
    key = min(score - score % 5, 100)
    return next(letter for floor, letter in GRADES if key >= floor)


@dataclass
class Result:
    test: str
    outcome: str
    modifier: int


def final_score(results: list[Result]) -> int:
    """100 plus every penalty; bonuses count only when that already reaches 90."""
    uncurved = 100 + sum(r.modifier for r in results if r.modifier < 0)
    curved = 100 + sum(r.modifier for r in results)
    return max(curved if uncurved >= MINIMUM_SCORE_FOR_EXTRA_CREDIT else uncurved, 0)


# The tests, each from what ProbeGoblin already fetched


def test_csp(page: Page, info, https: bool) -> Result:
    name = "Content Security Policy"
    policies = csp.page_policies(page, info)
    enforced = [p for p in policies if p.enforced]
    if not enforced:
        if any(p.report_only for p in policies):
            return Result(name, "Report-Only only, nothing enforced", -25)
        return Result(name, "Not implemented", -25)
    # Every enforced policy applies, so the strictest one decides.
    return max((_csp_one(p, https) for p in enforced), key=lambda r: r.modifier)


def _csp_one(policy: csp.Policy, https: bool) -> Result:
    name = "Content Security Policy"

    def sources(*names: str) -> set[str]:
        for directive in names:
            value = policy.get(directive)
            if value is not None:
                return {s.lower() for s in value}
        return {"*"}

    script = sources("script-src", "default-src")
    style = sources("style-src", "default-src")
    objects = sources("object-src", "default-src")
    hashed = any(s.startswith(("'sha256-", "'sha384-", "'sha512-", "'nonce-")) for s in script)
    for chosen in (script, style):
        if any(s.startswith(("'sha256-", "'sha384-", "'sha512-", "'nonce-")) for s in chosen):
            chosen.discard("'unsafe-inline'")
    if "'strict-dynamic'" in script:
        if not hashed:
            return Result(name, "Invalid: 'strict-dynamic' without a nonce or hash", -25)
        script = {
            s
            for s in script
            if s not in ("'self'", "'unsafe-inline'")
            and not any(s.startswith(b) for b in DANGEROUSLY_BROAD)
        }
    active = [
        s for d, v in policy.directives.items() if d not in ("img-src", "media-src") for s in v
    ]
    passive = [s for d in ("img-src", "media-src") for s in (policy.get(d) or [])]
    if script & (DANGEROUSLY_BROAD | UNSAFE_INLINE) or objects & DANGEROUSLY_BROAD:
        return Result(
            name, "Unsafe: inline, data: or broad sources in script-src or object-src", -20
        )
    if https and any(s.lower().startswith(("http:", "ftp:")) for s in active):
        return Result(name, "Allows active content over HTTP", -20)
    if "'unsafe-eval'" in script | style:
        return Result(name, "Allows 'unsafe-eval'", -10)
    if https and any(s.lower().startswith(("http:", "ftp:")) for s in passive):
        return Result(name, "Allows images or media over HTTP", -10)
    if style & (DANGEROUSLY_BROAD | UNSAFE_INLINE):
        return Result(name, "Unsafe sources in style-src only", 0)
    if [s.lower() for s in (policy.get("default-src") or [])] == ["'none'"]:
        return Result(name, "default-src 'none', nothing unsafe", 10)
    return Result(name, "Implemented without 'unsafe-inline' or 'unsafe-eval'", 5)


def test_cookies(cookies: list[cookielib.SetCookie], hsts: bool) -> Result:
    name = "Cookies"
    if not cookies:
        return Result(name, "No cookies set", 0)
    worst: Result | None = None

    def note(outcome: str, modifier: int) -> None:
        nonlocal worst
        if worst is None or modifier < worst.modifier:
            worst = Result(name, outcome, modifier)

    missing_samesite = False
    for cookie in cookies:
        key = cookie.name.lower()
        session = "login" in key or "sess" in key
        samesite = (cookie.samesite or "").lower()
        if not cookie.secure and samesite == "none":
            note(f"{cookie.name}: SameSite=None without Secure", -20)
        if not cookie.secure:
            if hsts:
                note(f"{cookie.name}: no Secure, but HSTS protects it", -5)
            else:
                note(f"{cookie.name}: no Secure flag", -20)
        if "csrf" in key and not samesite:
            note(f"{cookie.name}: anti-CSRF cookie without SameSite", -20)
        if session and not cookie.secure:
            if hsts:
                note(f"{cookie.name}: session cookie without Secure, HSTS protects it", -10)
            else:
                note(f"{cookie.name}: session cookie without Secure", -40)
        if session and not cookie.httponly:
            note(f"{cookie.name}: session cookie without HttpOnly", -30)
        missing_samesite = missing_samesite or not samesite
    if worst is not None:
        return worst
    if missing_samesite:
        return Result(name, "Secure, session cookies HttpOnly, SameSite missing on some", 0)
    return Result(name, "Secure, session cookies HttpOnly, all with SameSite", 5)


def test_cors(page: Page | None) -> Result:
    name = "Cross-origin resource sharing"
    acao = (page.header("access-control-allow-origin") or "").strip() if page else ""
    if page is None or not acao:
        return Result(name, "Not implemented", 0)
    if acao == "*":
        return Result(name, "Public access (*)", 0)
    credentials = (page.header("access-control-allow-credentials") or "").strip().lower()
    if acao.lower() == CORS_ORIGIN and credentials == "true":
        return Result(name, "Any origin reflected with credentials", -50)
    return Result(name, "Restricted access", 0)


def test_redirection(start: str, page: Page | None) -> Result:
    name = "Redirection"
    if page is None or page.status is None:
        return Result(name, "No plain HTTP to redirect", 0)
    route = [hop.url for hop in page.chain] or [page.url]
    if page.offsite_redirect:
        route.append(page.offsite_redirect)
    if len(route) == 1:
        return Result(name, "Plain HTTP does not redirect", -20)
    if not route[-1].startswith("https://"):
        return Result(name, "Does not end on HTTPS", -20)
    if route[1].startswith("http://"):
        return Result(name, "First redirect stays on HTTP", -10)
    if httpx.URL(route[1]).host != httpx.URL(start).host:
        return Result(name, "First redirect goes to another host", -5)
    return Result(name, "Redirects to HTTPS", 0)


def test_referrer(page: Page, info) -> Result:
    name = "Referrer Policy"
    values = page.header_all("referrer-policy")
    if info is not None:
        values += info.meta_content("referrer")
    tokens = [t.strip().lower() for v in values for t in v.split(",") if t.strip()]
    if not tokens:
        return Result(name, "Not implemented", 0)
    valid = [t for t in tokens if t in PRIVATE_REFERRER | UNSAFE_REFERRER]
    if not valid:
        return Result(name, "Invalid value", -5)
    if valid[-1] in PRIVATE_REFERRER:
        return Result(name, f"Private ({valid[-1]})", 5)
    return Result(name, f"Unsafe ({valid[-1]})", -5)


def test_hsts(page: Page, https: bool) -> Result:
    name = "Strict Transport Security"
    if not https:
        return Result(name, "Not available over plain HTTP", -20)
    value = page.header("strict-transport-security")
    if not value:
        return Result(name, "Not implemented", -20)
    max_age = None
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1].strip().strip('"'))
            except ValueError:
                max_age = None
    if max_age is None:
        return Result(name, "Header invalid (no max-age)", -20)
    if max_age < SIX_MONTHS:
        return Result(name, f"max-age {max_age}, under six months", -10)
    return Result(name, f"max-age {max_age} (preload list not checked)", 0)


def test_sri(page: Page, info, target_host: str) -> Result:
    name = "Subresource Integrity"
    if info is None or not page.is_html:
        return Result(name, "Not an HTML page", 0)
    scripts = info.scripts
    if not scripts:
        return Result(name, "No scripts loaded", 0)
    https = page.url.startswith("https://")
    worst: Result | None = None
    foreign = False
    same_with_sri = False

    def note(outcome: str, modifier: int) -> None:
        nonlocal worst
        if worst is None or modifier < worst.modifier:
            worst = Result(name, outcome, modifier)

    for script in scripts:
        src = script.src.strip()
        relative_protocol = src.startswith("//") and not src.startswith("///")
        full = src.lower().startswith(("http://", "https://"))
        if not relative_protocol and not full:
            secure_origin, secure_scheme = True, https
        else:
            host = httpx.URL(("https:" + src) if relative_protocol else src).host or ""
            same_domain = relative_protocol or _registrable(host) == _registrable(target_host)
            secure_origin = same_domain and not relative_protocol
            secure_scheme = src.lower().startswith("https://")
        if secure_origin:
            same_with_sri = same_with_sri or bool(script.integrity and secure_scheme)
            continue
        foreign = True
        if script.integrity and not secure_scheme:
            note(f"SRI on {src}, but loaded over HTTP", -20)
        elif not script.integrity and secure_scheme:
            note(f"No SRI on {src}", -5)
        elif not script.integrity:
            note(f"No SRI on {src}, loaded over HTTP", -50)
    if worst is not None:
        return worst
    if foreign:
        return Result(name, "SRI on every external script, all over HTTPS", 5)
    if same_with_sri:
        return Result(name, "SRI used, all scripts over HTTPS", 5)
    return Result(name, "No SRI, but all scripts from the same site", 0)


def _registrable(host: str) -> str:
    """Rough registrable domain: the last two labels, three under a two-letter ccTLD's
    second level (co.uk, com.au). Good enough to tell the site's own CDN from a third party."""
    labels = host.lower().rstrip(".").split(".")
    if (
        len(labels) >= 3
        and len(labels[-1]) == 2
        and labels[-2] in {"co", "com", "org", "net", "ac", "gov", "edu"}
    ):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def test_nosniff(page: Page) -> Result:
    name = "X-Content-Type-Options"
    value = page.header("x-content-type-options")
    if value is None:
        return Result(name, "Not implemented", -5)
    if value.strip().lower() == "nosniff":
        return Result(name, "nosniff", 0)
    return Result(name, f"Invalid value {value!r}", -5)


def test_framing(page: Page) -> Result:
    name = "X-Frame-Options"
    if any(p.get("frame-ancestors") for p in csp.page_policies(page, None) if p.enforced):
        return Result(name, "Set through CSP frame-ancestors", 5)
    value = (page.header("x-frame-options") or "").strip().lower()
    if not value:
        return Result(name, "Not implemented", -20)
    if value in ("deny", "sameorigin"):
        return Result(name, value.upper(), 0)
    if value.startswith("allow-from "):
        return Result(name, "ALLOW-FROM", 0)
    return Result(name, f"Invalid value {value!r}", -20)


def test_corp(page: Page) -> Result:
    name = "Cross-Origin-Resource-Policy"
    value = page.header("cross-origin-resource-policy")
    if value is None:
        return Result(name, "Not implemented", 0)
    value = value.strip().lower()
    if value in ("same-origin", "same-site"):
        return Result(name, value, 10)
    if value == "cross-origin":
        return Result(name, value, 0)
    return Result(name, f"Invalid value {value!r}", -5)


class GradeGoblin(Goblin):
    name = "GradeGoblin"
    flag = "grade"
    prefix = "GRD"
    order = 200  # after the other HTTP modules, so it can reuse the HTTP redirect check
    description = "One header grade per target, scored like Mozilla's HTTP Observatory"

    def estimate_requests(self, settings) -> int:
        return 2  # landing page with an Origin header, and plain HTTP when not already fetched

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        landing = ctx.store.landing
        if landing is None or landing.status is None:
            result.not_assessed_reason = "landing page not retrieved"
            return result
        info = ctx.store.info(landing)
        https = (landing.final_url or landing.url).startswith("https://")
        cors_page = await ctx.fetch(
            landing.final_url or landing.url, self.name, headers={"Origin": CORS_ORIGIN}
        )
        http_page = ctx.summary.get("http_check")
        if not isinstance(http_page, Page) and ctx.https:
            http_page = await ctx.fetch(
                f"http://{ctx.host}/", self.name, purpose=PURPOSE_HTTP_CHECK
            )
        hsts = https and bool(landing.header("strict-transport-security"))
        cookies = []
        hops = landing.chain or []
        values = [v for hop in hops for v in hop.header_all("set-cookie")]
        for value in values or landing.header_all("set-cookie"):
            parsed = cookielib.parse_set_cookie(value)
            if parsed is not None:
                cookies.append(parsed)
        results = [
            test_csp(landing, info, https),
            test_cookies(cookies, hsts),
            test_cors(cors_page if cors_page.status is not None else None),
            # A plain HTTP target is its own HTTP entry point: it must redirect to HTTPS.
            test_redirection(f"http://{ctx.host}/", http_page if ctx.https else landing),
            test_referrer(landing, info),
            test_hsts(landing, https),
            test_sri(landing, info, ctx.host),
            test_nosniff(landing),
            test_framing(landing),
            test_corp(landing),
        ]
        score = final_score(results)
        grade = grade_for(score)
        ctx.summary["grade"] = f"{grade} ({score}/100)"
        uncurved = 100 + sum(r.modifier for r in results if r.modifier < 0)
        bonus_note = (
            ""
            if uncurved >= MINIMUM_SCORE_FOR_EXTRA_CREDIT
            else f"\nBonuses not counted: the score before them is {uncurved}, under 90"
        )
        result.tables.append(
            Table(
                title=f"Header grade {grade} ({score}/100)",
                columns=["Test", "Result", "Score"],
                rows=[
                    [r.test, r.outcome, f"{r.modifier:+d}" if r.modifier else "0"] for r in results
                ],
                caption="Scored like Mozilla's HTTP Observatory: 100 plus penalties, bonuses "
                "only from 90. HSTS preloading is not checked.",
            )
        )
        result.findings.append(
            self.finding(
                title="Header grade",
                status=Status.OBSERVATION,
                affected_url=landing.final_url or landing.url,
                observed=f"{grade} ({score}/100), scored like Mozilla's HTTP Observatory"
                + "".join(
                    f"\n{r.test}: {r.outcome} ({r.modifier:+d})" for r in results if r.modifier < 0
                )
                + bonus_note,
                why_it_matters=(
                    "A single summary of the security headers, comparable across targets and "
                    "with the public Observatory. The findings above carry the detail and levels."
                ),
                reproduce=[
                    "https://developer.mozilla.org/en-US/observatory (scan the same host to "
                    "compare; it may differ where it checks the HSTS preload list)"
                ],
            )
        )
        return result
