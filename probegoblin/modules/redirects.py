"""RedirectGoblin: HTTPS enforcement, redirect behaviour, mixed content, redirect parameters."""

from __future__ import annotations

import re
from dataclasses import dataclass

import httpx

from probegoblin.core.context import TargetContext
from probegoblin.core.findings import merge_across_pages
from probegoblin.core.htmlparse import ACTIVE
from probegoblin.core.http_client import PURPOSE_HTTP_CHECK
from probegoblin.core.models import Finding, ModuleResult, Page, Status
from probegoblin.core.registry import Goblin

REDIRECT_PARAMS = {
    "next",
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "returnurl",
    "return_url",
    "return_to",
    "returnto",
    "continue",
    "dest",
    "destination",
    "goto",
    "target",
    "callback",
}
PERMANENT = {301, 308}
MEDIA = {"element", "image", "video", "audio", "media"}  # Chromium's names for passive content
HTTP_GREP = " | grep -oiE '(src|href|action)=.http://[^\"'\\'' >]+'"


@dataclass
class Mixed:
    kind: str
    url: str
    page: str
    active: bool


class RedirectGoblin(Goblin):
    name = "RedirectGoblin"
    flag = "redirects"
    prefix = "RED"
    order = 80
    uses_browser = True
    description = (
        "HTTP to HTTPS redirect, downgrades, chains, mixed content, redirect parameters, "
        "Basic or Digest auth over HTTP"
    )

    def estimate_requests(self, settings) -> int:
        return 1 + settings.max_redirects

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        result.findings.extend(await self._https_enforcement(ctx))
        result.findings.extend(self._cleartext_auth(ctx))
        result.findings.extend(self._downgrades(ctx))
        result.findings.extend(self._chains(ctx))
        result.findings.extend(self._mixed_content(ctx))
        result.findings.extend(merge_across_pages(self._insecure_forms(ctx)))
        result.findings.extend(self._redirect_params(ctx))
        if ctx.browser is None:
            result.findings.append(
                self.not_assessed(
                    ctx.target,
                    "Mixed content seen by the browser",
                    f"{ctx.browser_reason}; mixed content was checked from HTML only",
                )
            )
        return result

    def _cleartext_auth(self, ctx: TargetContext) -> list[Finding]:
        """HTTP authentication challenges on plain HTTP: the browser would send the password
        in the clear (Basic) or as a crackable hash (Digest)."""
        responses: list[tuple[str, str]] = []  # (url, WWW-Authenticate)
        pages = list(ctx.store.all_pages())
        if isinstance(ctx.summary.get("http_check"), Page):
            pages.append(ctx.summary["http_check"])
        for page in pages:
            for url, code, values in [
                (page.final_url or page.url, page.status, page.header_all("www-authenticate"))
            ] + [(h.url, h.status, h.header_all("www-authenticate")) for h in page.chain]:
                if code == 401 and url.startswith("http://"):
                    responses += [(url, v) for v in values]
        found: dict[str, list[str]] = {}
        for url, value in responses:
            scheme = value.strip().split(" ", 1)[0].lower()
            if scheme in ("basic", "digest") and url not in found.setdefault(scheme, []):
                found[scheme].append(url)
        out = []
        for scheme, status, why in (
            (
                "basic",
                Status.HIGH,
                "Basic authentication sends the username and password, only base64 encoded, "
                "with every request. Over plain HTTP anyone on the network path can read them.",
            ),
            (
                "digest",
                Status.MEDIUM,
                "Digest authentication sends a hash of the password that can be captured over "
                "plain HTTP and cracked offline, and the connection itself is not protected.",
            ),
        ):
            urls = found.get(scheme)
            if not urls:
                continue
            out.append(
                self.finding(
                    title=f"{scheme.title()} authentication over unencrypted HTTP",
                    status=status,
                    affected_url=urls[0],
                    observed="401 with WWW-Authenticate: "
                    + scheme.title()
                    + " on "
                    + ", ".join(urls[:5])
                    + (f" and {len(urls) - 5} more" if len(urls) > 5 else ""),
                    expected="Authentication only over HTTPS",
                    why_it_matters=why,
                    remediation=(
                        "Serve the protected area only over HTTPS and redirect HTTP to HTTPS "
                        "before any authentication challenge."
                    ),
                    reproduce=[ctx.curl(urls[0], "-sI") + " | grep -i '^www-authenticate'"],
                )
            )
        return out

    def _browser_mixed(self, ctx: TargetContext) -> list[Mixed]:
        """Insecure requests Chromium reported. It calls images, audio and video "element"."""
        seen: list[Mixed] = []
        if ctx.browser is None:
            return seen
        for message in ctx.browser.console:
            match = re.search(r"requested an insecure (\w[\w ]*?) '([^']+)'", message.text)
            if "Mixed Content" in message.text and match:
                kind, url = match.groups()
                seen.append(Mixed(kind, url, message.page_url, kind.split()[0] not in MEDIA))
        for response in ctx.browser.responses:
            if response.page_url.startswith("https://") and response.url.startswith("http://"):
                kind = response.resource_type
                seen.append(Mixed(kind, response.url, response.page_url, kind not in MEDIA))
        return seen

    def _mixed_content(self, ctx: TargetContext) -> list[Finding]:
        """One finding for active and one for passive mixed content: what the HTML refers to and
        what the browser requested are the same problem, and so is each page it is on."""
        in_html = self._html_mixed(ctx)
        in_browser = self._browser_mixed(ctx)
        known: dict[str, Mixed] = {}
        for item in [*in_html, *in_browser]:  # the HTML's tag says what the resource is
            known.setdefault(item.url, item)
        html_pages: dict[str, list[str]] = {}
        for item in in_html:
            html_pages.setdefault(item.url, []).append(item.page)
        out: list[Finding] = []
        for active in (True, False):
            urls = [url for url, item in known.items() if item.active == active]
            if not urls:
                continue
            requested = {i.url for i in in_browser}
            lines = [
                f"{known[url].kind}: {url}"
                + (" (requested by Chromium)" if url in requested else "")
                for url in urls[:10]
            ]
            if len(urls) > 10:
                lines.append(f"and {len(urls) - 10} more")
            pages = list(dict.fromkeys(i.page for i in [*in_html, *in_browser] if i.url in urls))
            page = next((html_pages[u][0] for u in urls if u in html_pages), pages[0])
            others = [p for p in pages if p != page]
            if others:
                lines.append(
                    f"Also on: {', '.join(others[:5])}"
                    + (f" and {len(others) - 5} more" if len(others) > 5 else "")
                )
            from_html = any(u in html_pages for u in urls)
            out.append(
                self.finding(
                    title="Active mixed content" if active else "Passive mixed content",
                    status=Status.MEDIUM if active else Status.LOW,
                    affected_url=page,
                    observed="\n".join(lines),
                    why_it_matters=(
                        "Scripts, styles or frames over HTTP can be altered in transit. "
                        "Browsers block most of them, which also breaks the page."
                        if active
                        else "Images or media over HTTP can be swapped or observed in transit; "
                        "modern browsers upgrade or block many of them."
                    ),
                    remediation="Load every subresource over HTTPS.",
                    reproduce=[
                        (
                            ctx.curl(page, "-s") + HTTP_GREP
                            if from_html
                            else f"Open {page} in Chromium, then DevTools > Console, and look for "
                            "Mixed Content messages"
                        )
                    ],
                )
            )
        if not out and ctx.browser is not None:
            out.append(
                self.finding(
                    title="No mixed content",
                    status=Status.OK,
                    affected_url=ctx.target,
                    why_it_matters="Check passed.",
                )
            )
        return out

    async def _https_enforcement(self, ctx: TargetContext) -> list[Finding]:
        if not ctx.https:
            return [
                self.finding(
                    title="Target scanned over plain HTTP",
                    status=Status.OBSERVATION,
                    affected_url=ctx.target,
                    observed=f"Target URL uses http:// ({ctx.target})",
                    why_it_matters=(
                        "HTTPS was not checked because it is outside the target given. Traffic to "
                        "this URL is unencrypted."
                    ),
                    manual_steps=["Check whether the same site is served over HTTPS."],
                )
            ]
        url = f"http://{ctx.host}/"
        page = await ctx.fetch(url, self.name, purpose=PURPOSE_HTTP_CHECK)
        ctx.summary["http_check"] = page  # reused by GradeGoblin's redirection test
        reproduce = [ctx.curl(url, "-sI")]
        if page.status is None:
            return [
                self.finding(
                    title="Plain HTTP not served",
                    status=Status.OK,
                    affected_url=url,
                    observed=f"No response on port 80 ({page.error})",
                    why_it_matters="Check passed.",
                )
            ]
        first = page.chain[0]
        location = first.header("location")
        if first.status in (301, 302, 303, 307, 308) and location:
            target = httpx.URL(url).join(location)
            hops = " -> ".join(f"{h.status} {h.url}" for h in page.chain)
            if target.scheme != "https":
                ends_https = (page.final_url or "").startswith("https://")
                return [
                    self.finding(
                        title=(
                            "HTTP redirects elsewhere before HTTPS"
                            if ends_https
                            else "HTTP does not redirect to HTTPS"
                        ),
                        status=Status.INFO if ends_https else Status.MEDIUM,
                        affected_url=url,
                        observed=hops
                        + (f" -> {page.offsite_redirect}" if page.offsite_redirect else ""),
                        expected=f"301 to https://{ctx.host}/",
                        why_it_matters="The first hop stays on plain HTTP, open to interception.",
                        remediation="Redirect plain HTTP straight to HTTPS with a 301.",
                        reproduce=reproduce,
                    )
                ]
            out = []
            if target.host != ctx.host:
                out.append(
                    self.finding(
                        title="HTTP redirects to HTTPS on another host",
                        status=Status.INFO,
                        affected_url=url,
                        observed=f"{first.status} Location: {location}",
                        why_it_matters=(
                            "The redirect also changes the hostname, so HSTS for this host is "
                            "only learnt after a further redirect."
                        ),
                        remediation=f"Redirect to https://{ctx.host}/ first, then canonicalise.",
                        reproduce=reproduce,
                    )
                )
            if first.status not in PERMANENT:
                out.append(
                    self.finding(
                        title="HTTP to HTTPS redirect is not permanent",
                        status=Status.INFO,
                        affected_url=url,
                        observed=f"{first.status} Location: {location}",
                        expected="301 or 308",
                        why_it_matters="Temporary redirects are not cached by browsers.",
                        remediation="Use 301 or 308.",
                        reproduce=reproduce,
                    )
                )
            if not out:
                out.append(
                    self.finding(
                        title="HTTP redirects to HTTPS",
                        status=Status.OK,
                        affected_url=url,
                        observed=f"{first.status} Location: {location}",
                        why_it_matters="Check passed.",
                    )
                )
            return out
        return [
            self.finding(
                title="Site served over plain HTTP without redirect",
                status=Status.MEDIUM,
                affected_url=url,
                observed=f"{first.status} with content, no redirect to HTTPS",
                expected=f"301 to https://{ctx.host}/",
                why_it_matters=(
                    "Visitors who type the hostname or follow an http:// link use the site "
                    "unencrypted."
                ),
                remediation="Redirect every plain HTTP request to HTTPS with a 301.",
                reproduce=reproduce,
            )
        ]

    def _downgrades(self, ctx: TargetContext) -> list[Finding]:
        out: list[Finding] = []
        seen = set()
        for page in ctx.store.all_pages():
            for hop in page.chain:
                location = hop.header("location")
                if not location or not hop.url.startswith("https://"):
                    continue
                target = str(httpx.URL(hop.url).join(location))
                if target.startswith("http://") and (hop.url, target) not in seen:
                    seen.add((hop.url, target))
                    out.append(
                        self.finding(
                            title="HTTPS redirects to plain HTTP",
                            status=Status.MEDIUM,
                            affected_url=hop.url,
                            observed=f"{hop.status} Location: {location}",
                            why_it_matters="The user is moved off HTTPS onto an unencrypted URL.",
                            remediation="Keep every redirect on https://.",
                            reproduce=[ctx.curl(hop.url, "-sI") + " | grep -i '^location:'"],
                        )
                    )
        return out

    def _chains(self, ctx: TargetContext) -> list[Finding]:
        out: list[Finding] = []
        hosts = set()
        for page in ctx.store.all_pages():
            if page.error and "redirect loop" in page.error:
                out.append(
                    self.finding(
                        title="Redirect loop",
                        status=Status.OBSERVATION,
                        affected_url=page.url,
                        observed=" -> ".join(f"{h.status} {h.url}" for h in page.chain),
                        why_it_matters="The page never resolves; browsers show an error.",
                        reproduce=[ctx.curl(page.url, "-sIL", "--max-redirs 10")],
                    )
                )
            elif len(page.chain) > 3:
                out.append(
                    self.finding(
                        title="Long redirect chain",
                        status=Status.OBSERVATION,
                        affected_url=page.url,
                        observed=" -> ".join(f"{h.status} {h.url}" for h in page.chain),
                        why_it_matters="Each extra hop is one more request to act on.",
                    )
                )
            if page.offsite_redirect:
                host = httpx.URL(page.offsite_redirect).host
                if host and host != ctx.host:
                    hosts.add((page.url, page.offsite_redirect))
        canonical = [(src, dst) for src, dst in hosts if _same_site(ctx.host, dst)]
        external = [(src, dst) for src, dst in hosts if not _same_site(ctx.host, dst)]
        if canonical:
            src, dst = sorted(canonical)[0]
            out.append(
                self.finding(
                    title="Redirects to another hostname of the same site",
                    status=Status.OBSERVATION,
                    affected_url=src,
                    observed="\n".join(f"{s} -> {d}" for s, d in sorted(canonical)[:5]),
                    why_it_matters=(
                        "Hostname canonicalisation (for example www). The other hostname was "
                        "not requested; scan it as its own target if it is in scope."
                    ),
                )
            )
        if external:
            out.append(
                self.finding(
                    title="Redirects to other hosts (recorded, not followed)",
                    status=Status.OBSERVATION,
                    affected_url=sorted(external)[0][0],
                    observed="\n".join(f"{s} -> {d}" for s, d in sorted(external)[:10]),
                    why_it_matters="Informational. These hosts were not contacted.",
                )
            )
        return out

    def _html_mixed(self, ctx: TargetContext) -> list[Mixed]:
        out: list[Mixed] = []
        for page in ctx.store.html_pages():
            final = page.final_url or page.url
            info = ctx.store.info(page)
            if info is None or not final.startswith("https://"):
                continue
            for kind, ref in info.resources:
                if kind != "form" and ref.strip().lower().startswith("http://"):
                    out.append(Mixed(kind, ref.strip(), final, kind in ACTIVE))
        return out

    def _insecure_forms(self, ctx: TargetContext) -> list[Finding]:
        out: list[Finding] = []
        for page in ctx.store.html_pages():
            final = page.final_url or page.url
            info = ctx.store.info(page)
            if info is None or not final.startswith("https://"):
                continue
            forms = [
                ref
                for kind, ref in info.resources
                if kind == "form" and ref.strip().lower().startswith("http://")
            ]
            if not forms:
                continue
            login = any(
                f.has_password and (f.action or "").strip().lower().startswith("http://")
                for f in info.forms
            )
            out.append(
                self.finding(
                    title="Form submits over plain HTTP",
                    status=Status.HIGH if login else Status.MEDIUM,
                    affected_url=final,
                    observed="\n".join(forms[:5]),
                    why_it_matters="Data entered on an HTTPS page is sent unencrypted."
                    + (" The form has a password field." if login else ""),
                    remediation="Use an https:// form action.",
                    reproduce=[ctx.curl(final, "-s") + HTTP_GREP],
                )
            )
        return out

    def _redirect_params(self, ctx: TargetContext) -> list[Finding]:
        hits: dict[str, list[str]] = {}
        sources: dict[str, str] = {}
        for page_url, url, name in ctx.store.url_params:
            if name.lower() in REDIRECT_PARAMS:
                hits.setdefault(name, [])
                if url not in hits[name]:
                    hits[name].append(url)
                    sources.setdefault(url, page_url)
        out = []
        for name, urls in hits.items():
            page = sources[urls[0]]
            out.append(
                self.finding(
                    title=f"Redirect-style parameter '{name}'",
                    status=Status.MANUAL_CHECK,
                    affected_url=urls[0],
                    observed="\n".join(urls[:5]) + f"\nFound on {page}",
                    why_it_matters=(
                        "Parameters like this often control a redirect. Not tested; if the value "
                        "is not validated it may allow an open redirect."
                    ),
                    reproduce=[ctx.curl(page, "-s") + f" | grep -oE '[?&]{name}=[^\"&]*'"],
                    manual_steps=[
                        f"In Burp, set {name} to an external URL and check where the response "
                        "redirects.",
                        "Try scheme-relative (//host), backslash and encoded variants.",
                    ],
                )
            )
        return out


def _same_site(host: str, url: str) -> bool:
    other = httpx.URL(url).host or ""
    return other.removeprefix("www.") == host.removeprefix("www.")
