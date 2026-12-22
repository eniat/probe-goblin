"""CookieGoblin: assesses every cookie the target set, with purpose in mind."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from probegoblin.core import cookies as cookielib
from probegoblin.core.context import TargetContext
from probegoblin.core.findings import one_per_site
from probegoblin.core.htmlparse import Form, HtmlInfo, parse_html
from probegoblin.core.models import Finding, ModuleResult, Status, Table, worst
from probegoblin.core.registry import Goblin
from probegoblin.core.secrets import mask

# Session identifiers carried in a URL: ;jsessionid= path parameters and common query names.
SESSION_IN_URL = re.compile(
    r"(?i)(;|[?&])(jsessionid|phpsessid|aspsessionid[a-z]*|sessionid|session_id|sessid|sid|"
    r"cfid|cftoken)=([^&#;\s'\"<>]+)"
)
# socket.io and Engine.IO put a connection id (sid=) in every polling URL. It identifies a
# websocket connection, not a login session, so those URLs are left out.
REALTIME_TRANSPORT = re.compile(r"(?i)/(socket|engine)\.io/|[?&]EIO=\d")
# Short generic names: only counted when the value is long enough to be a session.
WEAK_SESSION_NAMES = {"sid", "cfid", "cftoken"}

MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"
SENSITIVE = (cookielib.SESSION, cookielib.CSRF, cookielib.UNKNOWN)
REMEMBER_NAME = re.compile(r"remember|persist|keep.?(me|logged|signed)|stay.?(logged|signed)", re.I)
REMEMBER_TEXT = re.compile(
    r"remember me|keep me (signed|logged) in|stay (signed|logged) in|"
    r"remember (this|my) (device|computer|browser)",
    re.I,
)


def remember_option(form: Form) -> str | None:
    """What shows the form offers to keep the user signed in, or None."""
    if not form.checkboxes:
        return None
    named = [c for c in form.checkboxes if REMEMBER_NAME.search(c)]
    label = REMEMBER_TEXT.search(form.text)
    if not named and not label:
        return None
    parts = []
    if named:
        parts.append(f"Checkbox {named[0]}")
    else:
        parts.append(f"Checkbox {form.checkboxes[0] or '(no name)'}")
    if label:
        parts.append(f"labelled {label.group(0)!r}")
    return " ".join(parts) + " on a form with a password field"


@dataclass
class SeenCookie:
    cookie: cookielib.SetCookie
    urls: list[str] = field(default_factory=list)
    variants: list[cookielib.SetCookie] = field(default_factory=list)

    @property
    def purpose(self) -> str:
        return cookielib.purpose(self.cookie.name)


@dataclass
class Problem:
    """One thing wrong with one cookie. what and why are the same for every cookie with it."""

    entry: SeenCookie
    status: Status
    what: str
    why: str
    fix: str | None
    detail: str = ""  # what is particular to this cookie, after what


SESSION_TITLE = "Session cookies with missing or weak attributes"
OTHER_TITLE = "Other cookies with missing or weak attributes"


def collect(ctx: TargetContext) -> dict[str, SeenCookie]:
    seen: dict[str, SeenCookie] = {}
    for page in ctx.store.all_pages():
        for hop in page.chain:
            for raw in hop.header_all("set-cookie"):
                cookie = cookielib.parse_set_cookie(raw)
                if cookie is None:
                    continue
                cookie.source_url = hop.url
                entry = seen.get(cookie.name)
                if entry is None:
                    seen[cookie.name] = SeenCookie(cookie, [hop.url], [cookie])
                    continue
                # The made-up URLs of the not-found check say nothing about the site.
                if hop.url not in entry.urls and page.source != "baseline":
                    entry.urls.append(hop.url)
                if all(v.signature() != cookie.signature() for v in entry.variants):
                    entry.variants.append(cookie)
    for cookie in getattr(ctx.browser, "cookies", None) or []:
        if cookie.name not in seen:
            seen[cookie.name] = SeenCookie(cookie, [cookie.source_url], [cookie])
    return seen


def lifetime(cookie: cookielib.SetCookie) -> str:
    if "max-age" in cookie.attrs:
        value = cookie.attrs["max-age"]
        if value.lstrip("-").isdigit():
            seconds = int(value)
            if seconds <= 0:
                return "expired (deletes cookie)"
            if seconds >= 86400:
                return f"{seconds // 86400} days"
            return f"{seconds // 3600} h" if seconds >= 3600 else f"{seconds} s"
        return f"Max-Age={value}"
    if "expires" in cookie.attrs:
        return f"until {cookie.attrs['expires']}"
    return "session"


class CookieGoblin(Goblin):
    name = "CookieGoblin"
    flag = "cookies"
    prefix = "COO"
    order = 30
    uses_browser = True
    description = (
        "Cookie attributes and scope, remember me, password autocomplete, session tokens in URLs"
    )

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        seen = collect(ctx)
        login = ctx.store.tagged("login", ok_only=False)
        login_url = login[0].url if login else ctx.target
        result.findings.append(
            self.finding(
                title="Cookies issued after login not assessed",
                status=Status.MANUAL_CHECK,
                affected_url=login_url,
                observed="Only cookies set before authentication were seen",
                why_it_matters=(
                    "Session cookies are often reissued at login with different attributes."
                ),
                reproduce=[
                    ctx.curl(login_url, "-s", "-o /dev/null", "-D -") + " | grep -i set-cookie"
                ],
                manual_steps=[
                    "Log in through Burp and inspect every Set-Cookie on the login response "
                    "and the next few responses.",
                    "Check the session cookie is replaced at login (no session fixation).",
                    "Check Secure, HttpOnly and SameSite on the post-login session cookie.",
                    "Log out, then replay a request with the old session cookie in Repeater. "
                    "It must be rejected; if it still works, the session is not invalidated "
                    "on logout.",
                ],
            )
        )
        result.findings.extend(one_per_site(self._remember_me(ctx)))
        result.findings.extend(one_per_site(self._password_autocomplete(ctx)))
        result.findings.extend(self._token_in_url(ctx))
        if not seen:
            if not result.findings[1:]:
                result.not_assessed_reason = "no cookies returned"
            return result
        sessions = []
        rows = []
        problems: list[Problem] = []
        for entry in seen.values():
            cookie = entry.cookie
            purpose = entry.purpose
            if purpose == cookielib.SESSION:
                sessions.append(cookie)
            rows.append(
                [
                    cookie.name,
                    purpose,
                    "yes" if cookie.secure else "no",
                    "yes" if cookie.httponly else "no",
                    cookie.samesite or "-",
                    lifetime(cookie),
                    cookie.domain or "host only",
                    cookie.path or "-",
                    "browser" if cookie.from_browser else "Set-Cookie",
                ]
            )
            found, passed = self._assess(entry)
            problems.extend(found)
            for _ in range(passed):
                result.findings.append(
                    self.finding(
                        title=f"Cookie {cookie.name}",
                        status=Status.OK,
                        affected_url=cookie.source_url,
                        why_it_matters="Check passed.",
                    )
                )
        result.findings.extend(self._grouped(ctx, problems))
        result.tables.append(
            Table(
                title="Cookies",
                columns=[
                    "Name",
                    "Purpose",
                    "Secure",
                    "HttpOnly",
                    "SameSite",
                    "Lifetime",
                    "Domain",
                    "Path",
                    "Set by",
                ],
                rows=rows,
            )
        )
        ctx.shared["session_cookies"] = sessions
        return result

    @staticmethod
    def _html_sources(ctx: TargetContext) -> list[tuple[str, HtmlInfo]]:
        """Fetched HTML, and for pages built by script, the browser's DOM."""
        out: list[tuple[str, HtmlInfo]] = []
        for page in ctx.store.all_pages():
            info = ctx.store.info(page)
            if info is not None and page.ok:
                out.append((page.final_url or page.url, info))
        for page in getattr(ctx.browser, "pages", None) or []:
            if page.dom:
                out.append((page.final_url or page.url, parse_html(page.dom)))
        return out

    def _password_autocomplete(self, ctx: TargetContext) -> list[Finding]:
        """Password fields a browser may offer to save: autocomplete not off or new-password,
        on the field or inherited from its form."""
        out: list[Finding] = []
        seen: set[str] = set()
        for url, info in self._html_sources(ctx):
            fields = []
            for form in info.forms:
                for name, value in form.passwords:
                    effective = value if value is not None else form.autocomplete
                    if effective in ("off", "new-password"):
                        continue
                    shown = f'autocomplete="{value}"' if value is not None else "no autocomplete"
                    if value is None and form.autocomplete is not None:
                        shown += f' (form autocomplete="{form.autocomplete}")'
                    fields.append(f"Password field {name or '(no name)'}: {shown}")
            if not fields or url in seen:
                continue
            seen.add(url)
            out.append(
                self.finding(
                    title="Password field allows autocomplete",
                    status=Status.INFO,
                    affected_url=url,
                    observed="\n".join(dict.fromkeys(fields)),
                    expected='autocomplete="off" on the password field or its form',
                    why_it_matters=(
                        "The browser may offer to store the password, so anyone using the same "
                        "computer or browser profile can sign in. Most browsers now ignore "
                        "autocomplete=off on login forms and OWASP supports password managers, "
                        "so this is reported as informational."
                    ),
                    remediation=(
                        'Set autocomplete="off" on password fields where policy requires it, or '
                        '"new-password" on registration and change forms.'
                    ),
                    reproduce=[
                        ctx.curl(url, "-s") + " | grep -ioE '<input[^>]*type=.?password[^>]*>'"
                    ],
                )
            )
        return out

    def _token_in_url(self, ctx: TargetContext) -> list[Finding]:
        """Session identifiers carried in URLs: links, form actions, redirects, final URLs."""
        sightings: list[tuple[str, str, str]] = []  # (parameter=masked, where, page)

        def check(url: str, where: str, page: str) -> None:
            try:
                parsed = httpx.URL(page).join(url)
            except (httpx.InvalidURL, ValueError):
                return
            if parsed.host and parsed.host.lower() != ctx.host.lower():
                return
            if REALTIME_TRANSPORT.search(str(parsed)):
                return  # socket.io / Engine.IO connection ids, not login sessions
            for match in SESSION_IN_URL.finditer(str(parsed)):
                name, value = match.group(2).lower(), match.group(3)
                if len(value) < (16 if name in WEAK_SESSION_NAMES else 8):
                    continue
                entry = (f"{name}={mask(value)}", where, page)
                if entry not in sightings:
                    sightings.append(entry)

        for page in ctx.store.all_pages():
            base = page.final_url or page.url
            check(base, "URL", base)
            for hop in page.chain:
                if hop.header("location"):
                    check(hop.header("location") or "", "redirect Location", hop.url)
        for url, info in self._html_sources(ctx):
            for ref in info.urls:
                check(ref, "link", url)
            for form in info.forms:
                if form.action:
                    check(form.action, "form action", url)
        for response in getattr(ctx.browser, "responses", None) or []:
            check(response.url, "request made by the browser", response.page_url)
        if not sightings:
            return []
        first_page = sightings[0][2]
        lines = [f"{param} in {where} on {page}" for param, where, page in sightings[:5]]
        if len(sightings) > 5:
            lines.append(f"and {len(sightings) - 5} more")
        return [
            self.finding(
                title="Session token in URL",
                status=Status.MEDIUM,
                affected_url=first_page,
                observed="\n".join(lines),
                expected="Session identifiers only in cookies",
                why_it_matters=(
                    "A session identifier in the URL leaks through browser history, proxy and "
                    "server logs, and the Referer header sent to other sites, so anyone who "
                    "sees the URL can take over the session."
                ),
                remediation=(
                    "Keep session identifiers in cookies only and turn off URL rewriting (for "
                    "Java, tracking-mode COOKIE; for PHP, session.use_only_cookies and "
                    "session.use_trans_sid=0)."
                ),
                reproduce=[
                    ctx.curl(first_page, "-s", "-D", "-")
                    + ' | grep -oiE "[;?&](jsessionid|phpsessid|aspsessionid[a-z]*|sessionid|'
                    'session_id|sessid|sid|cfid|cftoken)=[^&#\\"\' <>]+"'
                ],
                manual_steps=[
                    "Check whether the value is a live session: replay a request with only the "
                    "URL token (no cookie) and see if it is treated as logged in.",
                ],
            )
        ]

    def _remember_me(self, ctx: TargetContext) -> list[Finding]:
        """Login forms offering to keep the user signed in, from fetched HTML and, for pages
        built by script, from the browser's DOM."""
        out: list[Finding] = []
        seen: set[str] = set()
        for url, info in self._html_sources(ctx):
            for form in info.forms:
                if not form.has_password:
                    continue
                hit = remember_option(form)
                if hit is None or url in seen:
                    continue
                seen.add(url)
                out.append(
                    self.finding(
                        title="Remember me option on login form",
                        status=Status.LOW,
                        affected_url=url,
                        observed=hit,
                        why_it_matters=(
                            "Remember me keeps the user signed in with a long-lived token, often "
                            "for weeks. Anyone with the device or a copy of the token stays "
                            "logged in, which matters most on shared or public computers."
                        ),
                        remediation=(
                            "Remove the option if it is not needed. Otherwise give the token a "
                            "short lifetime, rotate it on each use and invalidate it on logout "
                            "and password change."
                        ),
                        reproduce=[
                            ctx.curl(url, "-s")
                            + " | grep -ioE '.{0,80}(remember|keep me|stay (signed|logged)).{0,80}'"
                        ],
                        manual_steps=[
                            "Log in with the option ticked and note the lifetime of the cookie or "
                            "token it sets.",
                            "Log out and check the remember-me token no longer logs you in.",
                        ],
                    )
                )
        return out

    def _grouped(self, ctx: TargetContext, problems: list[Problem]) -> list[Finding]:
        """One finding for the session cookies and one for the rest, each listing every cookie
        with what is wrong with it, at the worst level among them."""
        out: list[Finding] = []
        for title, session in ((SESSION_TITLE, True), (OTHER_TITLE, False)):
            found = [p for p in problems if (p.entry.purpose == cookielib.SESSION) == session]
            if not found:
                continue
            cookies: dict[str, list[Problem]] = {}
            whys: dict[str, tuple[str, list[str]]] = {}
            fixes: dict[str, list[str]] = {}
            for problem in found:
                name = problem.entry.cookie.name
                cookies.setdefault(name, []).append(problem)
                _why, names = whys.setdefault(problem.what, (problem.why, []))
                names.append(name)
                if problem.fix:
                    fixes.setdefault(problem.fix, []).append(name)
            lines, reproduce = [], []
            for name, its in cookies.items():
                entry = its[0].entry
                kind = "" if session else f" ({entry.purpose} cookie)"
                lines.append(f"{name}{kind}: {', '.join(p.what + p.detail for p in its)}")
                lines.append(f"  {_redacted(entry.cookie)}")
                if len(entry.urls) > 1:
                    lines.append(f"  Set on: {', '.join(entry.urls[:5])}")
                reproduce.append(self._reproduce(ctx, entry.cookie))
            several = len(cookies) > 1
            out.append(
                self.finding(
                    title=title,
                    status=worst([p.status for p in found]),
                    affected_url=found[0].entry.cookie.source_url,
                    observed="\n".join(lines),
                    expected="Secure; HttpOnly; SameSite=Lax or Strict" if session else None,
                    why_it_matters="\n".join(
                        f"{what[0].upper()}{what[1:]}: {why}" for what, (why, _n) in whys.items()
                    ),
                    remediation="\n".join(
                        fix + (f" ({', '.join(names)})" if several else "")
                        for fix, names in fixes.items()
                    )
                    or None,
                    reproduce=list(dict.fromkeys(reproduce)),
                    references=[MDN],
                )
            )
        return out

    @staticmethod
    def _reproduce(ctx: TargetContext, cookie: cookielib.SetCookie) -> str:
        url = cookie.source_url
        if cookie.from_browser:
            return f"Open {url} in a browser, then DevTools > Application > Cookies > {cookie.name}"
        pattern = re.escape(cookie.name).replace("'", "")
        return ctx.curl(url, "-s", "-o /dev/null", "-D -") + f" | grep -i 'set-cookie: {pattern}='"

    @staticmethod
    def _assess(entry: SeenCookie) -> tuple[list[Problem], int]:
        """What is wrong with one cookie, and how many checks it passed."""
        cookie = entry.cookie
        purpose = entry.purpose
        out: list[Problem] = []
        sensitive = purpose in SENSITIVE
        # Attribute problems are LOW on the cookie that holds the session, INFO on any other.
        level = Status.LOW if purpose == cookielib.SESSION else Status.INFO
        https = httpx.URL(cookie.source_url).scheme == "https"
        checks = 0

        def problem(status: Status, what: str, why: str, fix: str | None, detail: str = "") -> None:
            out.append(Problem(entry, status, what, why, fix, detail))

        if https and not cookie.secure:
            problem(
                level,
                "no Secure",
                "the browser will also send it over plain HTTP, where it can be read in transit."
                + ("" if sensitive else " Low impact for this kind of cookie."),
                "Add the Secure attribute.",
            )
        else:
            checks += 1

        if not cookie.httponly and purpose == cookielib.SESSION:
            problem(
                Status.LOW,
                "no HttpOnly",
                "script on the page, including injected script, can read the session cookie.",
                "Add the HttpOnly attribute.",
            )
        elif not cookie.httponly and purpose == cookielib.UNKNOWN:
            problem(
                Status.INFO,
                "no HttpOnly",
                "readable by script. Matters only if the cookie holds something sensitive; its "
                "purpose could not be determined.",
                "Add HttpOnly unless client-side script needs to read it.",
            )
        else:
            checks += 1

        samesite = cookie.samesite
        lowered = (samesite or "").lower()
        if samesite is not None and lowered not in ("strict", "lax", "none"):
            problem(
                level,
                "invalid SameSite value",
                "browsers treat an unknown value as if SameSite were absent.",
                "Use SameSite=Strict, Lax or None.",
            )
        elif lowered == "none" and not cookie.secure:
            problem(
                level,
                "SameSite=None without Secure",
                "current browsers reject SameSite=None cookies that are not Secure.",
                "Add Secure to SameSite=None cookies, or use SameSite=Lax.",
            )
        elif lowered == "none" and sensitive:
            problem(
                Status.INFO,
                "SameSite=None",
                "sent with cross-site requests, so CSRF protection must not rely on SameSite.",
                "Use SameSite=Lax or Strict unless cross-site use is required.",
            )
        elif samesite is None and purpose in (cookielib.SESSION, cookielib.CSRF):
            problem(
                Status.INFO,
                "no SameSite",
                "Chrome treats it as Lax; Firefox and Safari do not apply Lax by default, so "
                "cross-site requests may carry it.",
                "Set SameSite=Lax or Strict explicitly.",
            )
        else:
            checks += 1

        if purpose == cookielib.SESSION and cookie.persistent:
            problem(
                Status.INFO,
                "persistent",
                "it survives browser restarts.",
                "Use a session cookie (no Expires or Max-Age) unless 'remember me' is wanted.",
                f" ({lifetime(cookie)})",
            )

        domain = (cookie.domain or "").lstrip(".").lower()
        host = httpx.URL(cookie.source_url).host.lower()
        if domain and domain != host and sensitive:
            problem(
                Status.INFO,
                "scoped to the parent domain",
                "it is sent to every subdomain of that domain, so any of them can read it.",
                "Remove the Domain attribute so the cookie is host-only.",
                f" ({cookie.domain})",
            )

        name = cookie.name.lower()
        broken = []
        if name.startswith("__host-"):
            if not cookie.secure:
                broken.append("no Secure")
            if cookie.domain:
                broken.append("Domain set")
            if (cookie.path or "") != "/":
                broken.append("Path is not /")
        elif name.startswith("__secure-") and not cookie.secure:
            broken.append("no Secure")
        if broken:
            problem(
                level,
                "breaks its prefix rules",
                "browsers reject a __Host- or __Secure- cookie without the attributes its name "
                "promises.",
                "Set the attributes the __Host- or __Secure- prefix requires.",
                f" ({', '.join(broken)})",
            )

        if len(entry.variants) > 1:
            versions = " | ".join(_redacted(v) for v in entry.variants[:3])
            problem(
                Status.INFO,
                "set with different attributes",
                "the same cookie is set differently on different responses, so the weakest one "
                "may be the one in use.",
                "Set the cookie with the same attributes everywhere.",
                f" ({versions})",
            )
        return out, checks


def _redacted(cookie: cookielib.SetCookie) -> str:
    value = cookie.value
    shown = value[:4] + "..." if len(value) > 4 else value
    attrs = "; ".join(f"{k}={v}" if v else k for k, v in cookie.attrs.items())
    return f"{cookie.name}={shown}" + (f"; {attrs}" if attrs else "")
