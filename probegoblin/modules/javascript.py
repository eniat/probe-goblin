"""JSGoblin: JavaScript library versions from the live page and from file content, with
latest version, end-of-life status and known vulnerabilities."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from probegoblin.core import browser as browser_stage
from probegoblin.core import dnscheck, jsruntime
from probegoblin.core.browser import BrowserData
from probegoblin.core.context import TargetContext, Technology
from probegoblin.core.htmlparse import parse_html
from probegoblin.core.http_client import RequestCapReachedError
from probegoblin.core.models import (
    ORDER,
    SEVERITIES,
    Finding,
    ModuleResult,
    Status,
    Table,
    worst,
)
from probegoblin.core.registry import Goblin
from probegoblin.intelligence import lookup, versions
from probegoblin.intelligence.cache import IntelClient
from probegoblin.intelligence.latest import download_page
from probegoblin.intelligence.npm_registry import PackageInfo
from probegoblin.modules import _banners, _retire
from probegoblin.modules import _fingerprints as fingerprints
from probegoblin.modules._fingerprints import wappalyzer_package
from probegoblin.output import markdown

MAX_CVES_SHOWN = 8
MAX_SUMMARY = 110  # characters of each advisory's summary, so the grouped finding stays readable
CVES_PER_LIBRARY = 3  # advisories shown per library in the grouped finding; the table has all
SHORT_SUMMARY = 60  # characters of an advisory's summary on its one line in the grouped finding
# Per-library titles folded into the one "Outdated JavaScript libraries" finding.
OUTDATED_TITLE = re.compile(r" (has known vulnerabilities|is end of life|is outdated)$")
NO_VERSION = ": version unknown"  # end of the title of a library with no version found
MAX_DNS_HOSTS = 40
# Versions read from a script's URL or by Wappalyzer, used only when JSGoblin's own rules found
# none for the library. A URL version is confirmed when the file itself holds it.
URL_VERSION = "script URL"
FILE_NAME = "file name"  # slick-1.8.1.min.js: believed, but unconfirmed unless the file agrees
WAPPALYZER_JS = "Wappalyzer JS"
BANNER = "file banner"
CLEAN_VERSION = re.compile(r"^\d+(\.\d+)+(-[0-9A-Za-z.]+)?$")  # not "1.12.4.min"
VERSION_CONTEXT = 24  # characters before a version found in a file, for its grep


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


@dataclass
class Evidence:
    """One sighting of a library version, kept so it can be checked again."""

    method: str  # runtime, version banner, code signature, file hash, CDN URL, script URL,
    # file name, Wappalyzer JS, file banner, retire.js
    url: str  # the file, or for runtime the page as it ended up
    detail: str  # matched text, hash or URL; for runtime the expression
    page: str = ""  # page to load again: runtime page, or the page that loaded a script
    fresh: str = ""  # matched text from the second fetch, used in the reproduce command


@dataclass
class Problem:
    """A library version that is outdated, end of life or vulnerable, for the grouped finding
    and the CVE table."""

    name: str
    version: str
    source: str
    latest: str | None
    eol: str | None
    vulns: list
    fix: str | None
    cves_from: str | None
    confirmed: bool
    status: Status
    reproduce: list[str]
    # Where this copy lives when the library is loaded more than once on the site.
    where: str = ""  # "global" (what the runtime check read) or the file's short path
    global_version: str | None = None  # the global copy's version, when this one is not it
    siblings: list[str] = field(default_factory=list)  # other copies not in the finding
    info: PackageInfo | None = None  # where latest came from, deprecation and successor
    page: str | None = None  # where to get the latest release, for Fix


@dataclass
class Check:
    """Whether a second look found the same version, and what it saw."""

    confirmed: bool
    good: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    refuted: bool = False  # only a URL gave this version and the file says otherwise


def _quote(text: str) -> str:
    """Shell quoting that stays readable: double quotes when the text holds a single quote."""
    if "'" in text and not any(c in text for c in '"$`\\!'):
        return f'"{text}"'
    return shlex.quote(text)


def _looks_html(text: str) -> bool:
    return text.lstrip()[:15].lower().startswith(("<!doctype html", "<html"))


async def reload_pages(
    ctx: TargetContext, urls: list[str], chains: list[str] | None = None
) -> BrowserData | None:
    """Load pages again in a fresh browser, for the second look at runtime detections."""
    if not urls or ctx.browser is None or browser_stage.unavailable_reason():
        return None
    stage = browser_stage.BrowserStage(
        ctx.target, ctx.settings, js_chains=chains or [], frame_test=False
    )
    try:
        return await stage.run(urls)
    except Exception:  # a second look that fails leaves the detection unconfirmed
        return None


@dataclass
class Library:
    key: str
    name: str
    npm: str | None
    eol_product: str | None = None
    no_lookup: bool = False
    runtime: dict[str, set[str]] = field(default_factory=dict)  # version -> expressions
    static: dict[str, set[str]] = field(default_factory=dict)  # version -> methods
    filename: set[str] = field(default_factory=set)
    # version -> how: the file's banner, a filename, or Wappalyzer's script URL or JS property;
    # only when the library has no runtime or static version of its own
    candidates: dict[str, set[str]] = field(default_factory=dict)
    refuted: set[str] = field(default_factory=set)  # URL versions the file itself did not hold
    wappalyzer: str = ""  # Wappalyzer's name for it, to read its JS property again
    sources: dict[str, str] = field(default_factory=dict)  # version -> page (runtime)
    files: dict[str, str] = field(default_factory=dict)  # version -> JS file (static)
    present: bool = False
    unverified: bool = False
    evidence: dict[str, list[Evidence]] = field(default_factory=dict)  # version -> sightings
    checks: dict[str, Check] = field(default_factory=dict)  # version -> second look

    def add(self, version: str, evidence: Evidence) -> None:
        seen = self.evidence.setdefault(version, [])
        if not any(e.method == evidence.method and e.url == evidence.url for e in seen):
            seen.append(evidence)

    def confident_versions(self) -> list[str]:
        out = list(self.runtime)
        for version in [*self.static, *self.candidates]:
            if all(versions.compare(version, v) != 0 for v in out):
                out.append(version)
        return out

    def method(self, version: str) -> str:
        parts = []
        if version in self.runtime:
            label = "runtime"
            if self.unverified:
                label += " (expression not verified)"
            parts.append(label)
        parts.extend(sorted(self.static.get(version, set())))
        parts.extend(sorted(self.candidates.get(version, set())))
        return ", ".join(parts) or "-"


def version_text(text: str, version: str) -> str | None:
    """The text around a version written out in a file, so grep -F finds it; None when the
    file does not hold it. A version without a dot is too common to count."""
    if "." not in version:
        return None
    found = re.search(r"(?<![\w.])v?" + re.escape(version) + r"(?!\d|\.\d)", text)
    if found is None:
        return None
    line_start = text.rfind("\n", 0, found.start()) + 1
    low = max(line_start, found.start() - VERSION_CONTEXT)
    before = text[low : found.start()]
    if low > line_start and " " in before:  # start at a word, not part way through one
        before = before[before.index(" ") + 1 :]
    return (before + found.group(0)).lstrip()


def _name_only(lib: Library, version: str) -> bool:
    evidence = lib.evidence.get(version, [])
    return bool(evidence) and all(ev.method == FILE_NAME for ev in evidence)


def _seen_itself(tech: Technology) -> bool:
    """Detected on the site, not only implied by something else that was."""
    return not (tech.sources and tech.sources[0].startswith("implied by"))


def _key(npm: str | None, name: str) -> str:
    return (npm or name).lower()


ADVISORY_LEVELS = {
    "CRITICAL": Status.CRITICAL,
    "HIGH": Status.HIGH,
    "MODERATE": Status.MEDIUM,
    "MEDIUM": Status.MEDIUM,
    "LOW": Status.LOW,
}


def vuln_level(vulns) -> Status:
    """Worst of the CVSS bands (9 critical, 7 high, 4 medium, else low) and advisory
    severities. MEDIUM when neither is known."""
    levels = []
    for vuln in vulns:
        score = vuln.cvss_score
        if score is not None:
            levels.append(
                Status.CRITICAL
                if score >= 9
                else Status.HIGH if score >= 7 else Status.MEDIUM if score >= 4 else Status.LOW
            )
        elif vuln.severity and vuln.severity.upper() in ADVISORY_LEVELS:
            levels.append(ADVISORY_LEVELS[vuln.severity.upper()])
    return worst(levels) if levels else Status.MEDIUM


class JSGoblin(Goblin):
    name = "JSGoblin"
    flag = "javascript"
    prefix = "JS"
    order = 140
    uses_browser = True
    description = "JS library versions (runtime and static), latest, EOL, CVEs and SRI"

    def estimate_requests(self, settings) -> int:
        # The second look fetches each same-host file with a detection again.
        from probegoblin.core.discovery import MAX_LICENSE_FILES

        return settings.max_js_files + MAX_LICENSE_FILES

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        libs = self.collect(ctx)
        reason = await self._retire_tool(ctx, libs)
        if reason:
            result.findings.append(
                self.not_assessed(ctx.target, "retire.js second opinion", reason)
            )
        if ctx.browser is None:
            result.findings.append(
                self.not_assessed(ctx.target, "Runtime library detection", ctx.browser_reason)
            )
        await self.verify(ctx, libs)
        intel = await self.intelligence(libs)
        rows: list[list[str]] = []
        per_library: list[Finding] = []
        problems: list[Problem] = []
        unknown: list[str] = []  # a version from Wappalyzer or a banner, but no npm package
        for lib in sorted(libs.values(), key=lambda item: item.name.lower()):
            if lib.npm is None and lib.candidates:
                unknown.extend(self._unlooked(ctx, lib, rows))
                continue
            per_library.extend(self._assess(ctx, lib, intel, rows, problems))
        if unknown:
            per_library.append(
                self.not_assessed(
                    ctx.target,
                    "Library versions not looked up",
                    "A version was found for these, but ProbeGoblin does not know their npm "
                    "package, so CVEs and the latest version were not checked: "
                    + ", ".join(unknown),
                )
            )
        per_library = self._unversioned(ctx, per_library)
        result.findings.extend(self._grouped(ctx, per_library, problems))
        cve_rows = self._cve_rows(problems)
        if rows:
            result.tables.append(
                Table(
                    title="JavaScript libraries",
                    columns=[
                        "Library",
                        "Detected",
                        "Method",
                        "Latest",
                        "EOL",
                        "CVEs",
                        "Status",
                        "Source",
                    ],
                    rows=rows,
                )
            )
        if cve_rows:
            result.tables.append(
                Table(
                    title="JavaScript library CVEs",
                    columns=[
                        "Library",
                        "Version",
                        "Advisory",
                        "Level",
                        "CVSS",
                        "Affected",
                        "Fixed in",
                        "EPSS",
                        "KEV",
                        "Source",
                    ],
                    rows=cve_rows,
                    grouped=True,
                    caption="Every advisory matched for the libraries in Outdated JavaScript "
                    "libraries. Unconfirmed versions are marked; confirm them before reporting.",
                )
            )
        if intel.notes:  # one finding, a line per source
            result.findings.append(
                self.not_assessed(ctx.target, "Vulnerability lookups", "\n".join(intel.notes))
            )
        result.findings.extend(self._sri(ctx))
        result.findings.extend(await self._dangling(ctx))
        result.findings.extend(self._coverage(ctx))
        if not libs and not result.findings:
            result.not_assessed_reason = "no JavaScript libraries identified"
        return result

    def collect(self, ctx: TargetContext) -> dict[str, Library]:
        known = {lib.name: lib for lib in jsruntime.libraries()}
        libs: dict[str, Library] = {}

        def get(npm: str | None, name: str) -> Library:
            key = _key(npm, name)
            if key not in libs:
                runtime = next((k for k in known.values() if _key(k.npm, k.name) == key), None)
                libs[key] = Library(
                    key=key,
                    name=runtime.name if runtime else name,
                    npm=npm,
                    eol_product=runtime.eol if runtime else None,
                    no_lookup=runtime.no_lookup if runtime else False,
                )
            return libs[key]

        if ctx.browser is not None:
            for page in ctx.browser.pages:
                for name, found in (page.runtime or {}).items():
                    spec = known.get(name)
                    if spec is None:
                        continue
                    lib = get(spec.npm, spec.name)
                    lib.present = True
                    lib.unverified = spec.verified is False
                    if found.get("version"):
                        version = spec.normalise(found["version"])
                        expression = found.get("expression") or ""
                        lib.runtime.setdefault(version, set()).add(expression)
                        lib.sources.setdefault(version, page.final_url or page.url)
                        lib.add(
                            version,
                            Evidence("runtime", page.final_url or page.url, expression, page.url),
                        )

        sources = self._scripts(ctx)
        seen = {url for url, *_ in sources}
        # Banners webpack moved out of bundles: the license file names each bundled library.
        licenses = [(p.final_url or p.url, p.text, None, "") for p in ctx.store.js_licenses]
        banners: dict[tuple[str, str], set[str]] = {}  # (library, file) -> versions in content
        for url, text, raw, loaded_by in sources + licenses:
            for hit in _retire.scan_content(url, text, raw):
                lib = get(hit.npm, hit.library)
                lib.present = True
                lib.static.setdefault(hit.version, set()).add(hit.method)
                lib.files.setdefault(hit.version, url)
                lib.add(hit.version, Evidence(hit.method, url, hit.evidence, loaded_by))
                banners.setdefault((lib.key, url), set()).add(hit.version)
        pages = {url: loaded_by for url, _, _, loaded_by in sources}
        for page_url, src in ctx.store.third_party_scripts:
            pages.setdefault(src, page_url)
        urls = [url for url, *_ in sources] + [
            src for _, src in ctx.store.third_party_scripts if src not in seen
        ]
        for url in urls:
            for hit in _retire.scan_url(url):
                lib = get(hit.npm, hit.library)
                lib.present = True
                if hit.method == "filename":
                    lib.filename.add(hit.version)
                    lib.files.setdefault("", url)
                    lib.files.setdefault(hit.version, url)
                    continue
                in_file = banners.get((lib.key, url))
                if in_file and hit.version not in in_file:
                    continue  # the file's own banner names another version: trust the file
                lib.static.setdefault(hit.version, set()).add(hit.method)
                lib.files.setdefault(hit.version, url)
                lib.add(hit.version, Evidence(hit.method, url, url, pages.get(url, "")))
        own = {key for key, lib in libs.items() if lib.confident_versions()}
        own |= self._banners(libs, get, sources + licenses, own)
        self._candidates(ctx, libs, get, sources, pages, own)
        return libs

    @staticmethod
    def _scripts(ctx: TargetContext) -> list[tuple[str, str, bytes | None, str]]:
        """Every script collected: (URL, text, raw bytes, page that loaded it in the browser)."""
        sources: list[tuple[str, str, bytes | None, str]] = []
        for page in ctx.store.js:
            sources.append((page.final_url or page.url, page.text, page.body, ""))
        seen = {url for url, *_ in sources}
        if ctx.browser is not None:
            for script in ctx.browser.scripts:
                # A script request answered with a login page or the app's catch-all page.
                if script.url not in seen and not _looks_html(script.body):
                    sources.append((script.url, script.body, None, script.page_url))
                    seen.add(script.url)
        return sources

    @staticmethod
    def _banners(libs: dict[str, Library], get, files, own: set[str]) -> set[str]:
        """Versions the files' own banners state, for libraries without a runtime or RetireJS
        version. Returns the libraries that got one."""
        read = [
            (url, loaded_by, banner)
            for url, text, _raw, loaded_by in files
            for banner in _banners.read_banners(text)
        ]
        stated = [(url, b.display, b.version) for url, _, b in read if b.npm]
        stated += [
            (ev.url, lib.name, version)
            for lib in libs.values()
            for version, evidence in lib.evidence.items()
            for ev in evidence
        ]
        found: set[str] = set()
        for url, loaded_by, banner in read:
            if banner.npm is None and any(
                version == banner.version and (file == url or _banners.part_of(banner.name, name))
                for file, name, version in stated
            ):
                continue  # a piece of a library that is already listed, such as a plugin file
            lib = get(banner.npm, banner.display)
            if lib.key in own:
                continue
            lib.present = True
            lib.candidates.setdefault(banner.version, set()).add(BANNER)
            lib.files.setdefault(banner.version, url)
            lib.add(banner.version, Evidence(BANNER, url, banner.evidence, loaded_by))
            found.add(lib.key)
        return found

    async def _retire_tool(self, ctx: TargetContext, libs: dict[str, Library]) -> str:
        """Add what the retire command finds in the collected scripts. Returns why it did not
        run, or an empty string."""
        scripts = [(url, text) for url, text, _raw, _page in self._scripts(ctx)]
        if not scripts:
            return ""
        hits, reason = await _retire.run_retire(scripts, ctx.settings.tool_limits.retire)
        pages = {url: loaded_by for url, _, _, loaded_by in self._scripts(ctx)}
        for hit in hits:
            key = _key(hit.npm, hit.library)
            lib = libs.setdefault(key, Library(key=key, name=hit.library, npm=hit.npm))
            lib.present = True
            same = [v for v in lib.confident_versions() if versions.compare(v, hit.version) == 0]
            version = same[0] if same else hit.version
            lib.static.setdefault(version, set()).add(_retire.TOOL_METHOD)
            if not same:
                lib.files.setdefault(version, hit.source)
                evidence = Evidence(
                    _retire.TOOL_METHOD, hit.source, version, pages.get(hit.source, "")
                )
                lib.add(version, evidence)
        return reason

    def _candidates(self, ctx: TargetContext, libs: dict[str, Library], get, sources, pages, own):
        """Versions for libraries JSGoblin's own rules found no version for: one in the
        script's filename, or one Wappalyzer's fingerprints read from a script URL or a JS
        property. Each is checked again in verify like any other version. A library Wappalyzer
        names without any version is listed too, as version unknown."""
        for lib in libs.values():
            if lib.key in own:
                continue
            for version in sorted(v for v in lib.filename if CLEAN_VERSION.match(v)):
                url = lib.files.get(version, "")
                lib.candidates.setdefault(version, set()).add("filename")
                lib.add(version, Evidence(FILE_NAME, url, url, pages.get(url, "")))
        scripts = [(loaded_by or ctx.target, url) for url, _, _, loaded_by in sources]
        scripts += list(ctx.store.third_party_scripts)
        for page in ctx.store.html_pages():  # never a catch-all page: its paths are wrong
            info = ctx.store.info(page)
            base = ctx.store.base_url(page)
            scripts += [(page.url, urljoin(base, s.src)) for s in info.scripts] if info else []
        scripts = list(dict.fromkeys(scripts))
        loaded_from = {src: page_url for page_url, src in scripts}
        for src, page_url in loaded_from.items():
            named = _banners.named_version(src)
            if named is None:
                continue
            lib = get(named[0], named[1])
            if lib.key in own:
                continue
            lib.present = True
            lib.candidates.setdefault(named[2], set()).add("filename")
            lib.files.setdefault(named[2], src)
            lib.add(named[2], Evidence(FILE_NAME, src, src, page_url))
        properties = []
        if ctx.browser is not None:
            properties = [
                (page.final_url or page.url, page.js_properties or {}) for page in ctx.browser.pages
            ]
        for seen in fingerprints.library_versions(scripts, properties):
            if not CLEAN_VERSION.match(seen.version):
                continue
            npm, name = wappalyzer_package(seen.name, seen.version)
            lib = get(npm, name)
            if lib.key in own:
                continue
            lib.present = True
            lib.wappalyzer = seen.name
            lib.candidates.setdefault(seen.version, set()).add(f"Wappalyzer ({seen.method})")
            if seen.method == "script URL":
                lib.files.setdefault(seen.version, seen.url)
                if not any(ev.url == seen.url for ev in lib.evidence.get(seen.version, [])):
                    lib.add(seen.version, Evidence(URL_VERSION, seen.url, seen.url, seen.page))
            else:
                chain = seen.method.removeprefix("JS ")
                lib.sources.setdefault(seen.version, seen.page)
                lib.add(seen.version, Evidence(WAPPALYZER_JS, seen.page, chain, seen.page))
        for name in self._detected(ctx):
            npm, display = wappalyzer_package(name, "")
            if any(lib.wappalyzer == name for lib in libs.values()):
                continue
            lib = get(npm, display)
            lib.present = True
            lib.wappalyzer = lib.wappalyzer or name
            found = fingerprints.script_for(name, scripts)
            if found and not lib.files:
                lib.files[""] = found[1]

    @staticmethod
    def _detected(ctx: TargetContext) -> list[str]:
        """JavaScript libraries Wappalyzer's fingerprints detect, with or without a version:
        TechnologyGoblin's list when it ran, else the same rules run here."""
        if "TechnologyGoblin" in ctx.results:
            names = [t.name for t in ctx.tech if _seen_itself(t)]
        else:
            ev = fingerprints.collect(ctx.store, ctx.browser)
            names = [d.name for d in fingerprints.match(ev, fingerprints.all_libraries())[0]]
        return [name for name in names if fingerprints.is_script_library(name)]

    # Second look: every version is checked again the way its reproduce step does it.

    async def verify(self, ctx: TargetContext, libs: dict[str, Library]) -> None:
        wanted = [(lib, v) for lib in libs.values() for v in lib.confident_versions()]
        files: list[str] = []
        pages: list[str] = []
        chains: list[str] = []
        for lib, version in wanted:
            for ev in lib.evidence.get(version, []):
                if ev.method in ("runtime", WAPPALYZER_JS):
                    target = pages
                    url = ev.page
                    if ev.method == WAPPALYZER_JS and ev.detail not in chains:
                        chains.append(ev.detail)
                elif ctx.client.scope.is_target(httpx.URL(ev.url)):
                    target, url = files, ev.url
                else:
                    target, url = pages, ev.page  # third party: only the page loads it
                if url and url not in target:
                    target.append(url)
        fetched = await asyncio.gather(*(self._refetch(ctx, url) for url in files))
        reloaded = await reload_pages(ctx, pages, chains) if pages else None
        bodies: dict[str, tuple[str, bytes | None]] = {}
        failed: dict[str, str] = {}
        for url, page in zip(files, fetched, strict=True):
            if page is None:
                failed[url] = "no response or request cap reached"
            elif not page.ok:
                failed[url] = f"status {page.status or 'no response'}"
            elif page.is_html:
                failed[url] = "returned HTML, not a script"
            else:
                bodies[url] = (page.text, page.body)
        if reloaded is not None:
            for script in reloaded.scripts:
                if not _looks_html(script.body):
                    bodies.setdefault(script.url, (script.body, None))
        visits = {p.url: p for p in reloaded.pages} if reloaded is not None else {}
        for lib, version in wanted:
            lib.checks[version] = self._check(lib, version, bodies, failed, visits, reloaded)
            if lib.checks[version].refuted:  # back to "version unknown", with the URL's hint
                lib.candidates.pop(version, None)
                lib.evidence.pop(version, None)
                lib.checks.pop(version, None)
                lib.refuted.add(version)

    async def _refetch(self, ctx: TargetContext, url: str):
        try:
            # follow_redirects makes it a fresh request rather than the stored copy
            return await ctx.fetch(
                url, self.name, follow_redirects=True, max_bytes=ctx.settings.max_js_bytes
            )
        except RequestCapReachedError:
            return None

    @staticmethod
    def _check(
        lib: Library,
        version: str,
        bodies: dict[str, tuple[str, bytes | None]],
        failed: dict[str, str],
        visits: dict,
        reloaded: BrowserData | None,
    ) -> Check:
        good: list[str] = []
        notes: list[str] = []
        refuted = 0  # URL versions whose file was read again and does not hold them
        spec = next((k for k in jsruntime.libraries() if k.name == lib.name), None)
        for ev in lib.evidence.get(version, []):
            if ev.method == "runtime":
                page = visits.get(ev.page)
                if page is None:
                    why = "browser not available" if reloaded is None else "page limit reached"
                    notes.append(f"Runtime: {ev.page} not visited again ({why})")
                    continue
                again = ((page.runtime or {}).get(lib.name) or {}).get("version")
                again = spec.normalise(again) if again and spec else again
                if again == version:
                    good.append(f"Runtime: {ev.detail} returned {version} again on a second visit")
                elif again:
                    notes.append(f"Runtime: {ev.detail} returned {again} on a second visit")
                else:
                    notes.append(f"Runtime: {lib.name} not found on a second visit to {ev.page}")
                continue
            if ev.method == WAPPALYZER_JS:
                page = visits.get(ev.page)
                if page is None:
                    why = "browser not available" if reloaded is None else "page limit reached"
                    notes.append(f"Wappalyzer: {ev.page} not visited again ({why})")
                    continue
                value = (page.js_properties or {}).get(ev.detail)
                again = fingerprints.js_version(lib.wappalyzer, ev.detail, value)
                if again == version:
                    good.append(f"Wappalyzer: {ev.detail} returned {version} again")
                elif again:
                    notes.append(f"Wappalyzer: {ev.detail} returned {again} on a second visit")
                else:
                    notes.append(f"Wappalyzer: {ev.detail} not found on a second visit")
                continue
            body = bodies.get(ev.url)
            if body is None:
                why = failed.get(ev.url) or "not loaded again on a second visit"
                notes.append(f"{ev.url} could not be checked again ({why})")
                continue
            if ev.method == URL_VERSION:
                text = version_text(body[0], version)
                if text:
                    good.append(f"The file holds the version from its URL: {text}")
                    ev.fresh = text
                else:
                    notes.append(f"Version is from the script URL only; {ev.url} does not hold it")
                    refuted += 1
                continue
            if ev.method == FILE_NAME:
                text = version_text(body[0], version)
                if text:
                    good.append(f"The file holds the version from its name: {text}")
                    ev.fresh = text
                else:
                    notes.append(f"Version is from the file's name; {ev.url} does not state one")
                continue
            if ev.method == BANNER:
                again_read = [
                    b for b in _banners.read_banners(body[0]) if _key(b.npm, b.display) == lib.key
                ]
                stated = [b for b in again_read if b.version == version]
                if stated:
                    good.append(f"File banner found again: {stated[0].evidence}")
                    ev.fresh = stated[0].evidence
                else:
                    changed = f" (it now says {again_read[0].version})" if again_read else ""
                    notes.append(f"File banner not found again in {ev.url}{changed}")
                continue
            if ev.method == _retire.TOOL_METHOD:
                text = version_text(body[0], version)
                if text:
                    good.append(f"The file still holds the version retire.js read: {text}")
                    ev.fresh = text
                else:
                    notes.append(f"retire.js read the version, but {ev.url} does not spell it out")
                continue
            hits = [
                h for h in _retire.scan_content(ev.url, *body) if _key(h.npm, h.library) == lib.key
            ]
            same = [h for h in hits if h.version == version]
            if ev.method == "CDN URL":
                if same:
                    good.append(f"File banner agrees with the URL: {same[0].evidence}")
                    ev.fresh = same[0].evidence
                elif hits:
                    notes.append(f"Version is from the URL path; the file says {hits[0].version}")
                else:
                    notes.append(
                        "Version is from the URL path only; the file has no version banner"
                    )
                continue
            if same:
                good.append(f"{ev.method.capitalize()} found again: {same[0].evidence}")
                ev.fresh = same[0].evidence
            else:
                now = f" (it now shows {hits[0].version})" if hits else ""
                notes.append(f"{ev.method.capitalize()} not found again in {ev.url}{now}")
        evidence = lib.evidence.get(version, [])
        only_url = version not in lib.runtime and version not in lib.static
        return Check(bool(good), good, notes, only_url and not good and refuted == len(evidence))

    async def intelligence(self, libs: dict[str, Library]) -> lookup.IntelReport:
        packages, eol, names = [], {}, []
        for lib in libs.values():
            if not lib.npm or lib.no_lookup:
                continue
            names.append(lib.npm)
            if lib.eol_product:
                eol[lib.npm] = lib.eol_product
            for version in lib.confident_versions():
                if versions.parse(version) is not None and (lib.npm, version) not in packages:
                    packages.append((lib.npm, version))
        if not names:
            return lookup.IntelReport()
        async with IntelClient() as client:
            return await lookup.libraries(client, packages, eol, sorted(set(names)))

    def _assess(
        self,
        ctx: TargetContext,
        lib: Library,
        intel: lookup.IntelReport,
        rows: list[list[str]],
        problems: list[Problem] | None = None,
    ) -> list[Finding]:
        out: list[Finding] = []
        info = intel.info_by_name.get(lib.npm) if lib.npm else None
        latest = info.latest if info else None
        latest_label = _latest_label(info)
        # Deprecated on npm or replaced by another package: no newer release will come.
        replaced = bool(info and (info.deprecated or info.successor))
        detected = lib.confident_versions()
        if not detected:
            hint = f"filename suggests {', '.join(sorted(lib.filename))}" if lib.filename else ""
            if lib.refuted:
                hint = (
                    f"script URL suggests {', '.join(sorted(lib.refuted))}, "
                    "which the file does not hold"
                )
            source = next(iter([*lib.files.values(), *lib.sources.values()]), ctx.target)
            rows.append(
                [lib.name, "Unknown", hint or "present", latest_label, "-", "-", "Unknown", source]
            )
            out.append(
                self.finding(
                    title=f"{lib.name}{NO_VERSION}",
                    status=Status.OBSERVATION,
                    affected_url=source,
                    observed=f"{lib.name} is loaded but its version could not be established"
                    + (f" ({hint})" if lib.refuted else "")
                    + (
                        f" ({hint}; a filename alone is not trusted)"
                        if hint and not lib.refuted
                        else ""
                    ),
                    why_it_matters="CVE check not possible: version unknown.",
                    manual_steps=[
                        f"Check the {lib.name} version in the browser console or the file banner."
                    ],
                )
            )
            return out
        disagree = len(detected) > 1
        first_problem = len(problems) if problems is not None else 0
        for version in detected:
            record = intel.libraries.get((lib.npm, version)) if lib.npm else None
            vulns = record.vulns if record else []
            eol = record.eol if record else None
            outdated = latest is not None and (versions.compare(version, latest) or 0) < 0
            statuses = []
            if outdated:
                statuses.append("Outdated")
            if replaced and info is not None:
                statuses.append(f"Replaced by {info.successor}" if info.successor else "Deprecated")
                outdated = True
            if vulns:
                statuses.append("Known vulnerability")
            if eol and eol.startswith("EOL"):
                statuses.append("EOL")
            if not statuses:
                statuses.append("Current" if latest else "Not checked")
            check = lib.checks.get(version)
            if check is not None and not check.confirmed:
                statuses.append("Unconfirmed")
            # online, offline (bundled RetireJS), None (nothing answered) or "n/a" (no lookup)
            cves_from = record.checked if record is not None else "n/a"
            if cves_from is None:
                statuses.append("CVEs not checked")
            source = lib.files.get(version) or lib.sources.get(version, ctx.target)
            offline = " (RetireJS offline)" if cves_from == "offline" else ""
            if vulns:
                cve_cell = (
                    f"{len(vulns)}: "
                    + ", ".join(v.label + (" (KEV)" if v.kev else "") for v in vulns[:3])
                    + offline
                )
            elif cves_from == "n/a":
                cve_cell = "-"
            elif cves_from is None:
                cve_cell = "? (lookup failed)"
            else:
                cve_cell = "0" + offline
            shown = version + (" (versions disagree)" if disagree else "")
            rows.append(
                [
                    lib.name,
                    shown,
                    lib.method(version),
                    latest_label,
                    eol or "-",
                    cve_cell,
                    ", ".join(statuses),
                    source,
                ]
            )
            before = len(problems) if problems is not None else 0
            out.extend(
                self._findings(
                    ctx,
                    lib,
                    version,
                    vulns,
                    eol,
                    outdated,
                    latest,
                    source,
                    check,
                    cves_from,
                    problems,
                    info,
                )
            )
            for problem in problems[before:] if problems is not None else []:
                problem.info = info
                problem.page = download_page(lib.npm, info)
        if problems is not None and disagree:
            self._locate(ctx, lib, detected, problems[first_problem:])
        return out

    def _unversioned(self, ctx: TargetContext, findings: list[Finding]) -> list[Finding]:
        """Two or more libraries with no version found are one finding, a line each. One on its
        own keeps its title."""
        found = [f for f in findings if f.title.endswith(NO_VERSION)]
        if len(found) < 2:
            return findings
        lines = []
        for finding in found:
            hint = re.search(r" \((.+)\)$", finding.observed or "")
            line = f"{finding.title.removesuffix(NO_VERSION)} in "
            line += self._short(ctx, finding.affected_url)
            lines.append(line + (f" ({hint.group(1)})" if hint else ""))
        merged = self.finding(
            title="JavaScript libraries with no version found",
            status=Status.OBSERVATION,
            affected_url=found[0].affected_url,
            observed="\n".join(lines),
            why_it_matters="These are loaded, but nothing on the site states their version, so "
            "they could not be checked for CVEs or compared with the latest release.",
            manual_steps=[
                "Check each version in the browser console or the top of its file, or ask the "
                "client which release is in use."
            ],
        )
        return [merged, *(f for f in findings if not f.title.endswith(NO_VERSION))]

    @staticmethod
    def _unlooked(ctx: TargetContext, lib: Library, rows: list[list[str]]) -> list[str]:
        """Table rows for a library with no npm package to look up; its labels for the
        NOT ASSESSED finding."""
        out = []
        for version in lib.confident_versions():
            check = lib.checks.get(version)
            status = "Not looked up (no npm package)"
            if check is not None and not check.confirmed:
                status += ", Unconfirmed"
            source = lib.files.get(version) or lib.sources.get(version, ctx.target)
            rows.append([lib.name, version, lib.method(version), "-", "-", "-", status, source])
            out.append(
                f"{lib.name} {version}"
                + (" (unconfirmed)" if check is not None and not check.confirmed else "")
            )
        return out

    def _locate(
        self, ctx: TargetContext, lib: Library, detected: list[str], found: list[Problem]
    ) -> None:
        """Say where each copy lives when one library is loaded in several versions: the one
        the runtime check read is the global copy, the others are in their files (often a
        private copy compiled into a bundle)."""
        global_version = next((v for v in detected if v in lib.runtime), None)

        def where(version: str) -> str:
            if version == global_version:
                return "global"
            return self._short(ctx, lib.files.get(version) or lib.sources.get(version, ""))

        listed = {p.version for p in found}
        for p in found:
            p.where = where(p.version)
            if p.version != global_version:
                p.global_version = global_version
            for version in detected:
                if version in listed:
                    continue
                check = lib.checks.get(version)
                state = "unconfirmed" if check is not None and not check.confirmed else "current"
                p.siblings.append(f"{version} ({where(version)}, {state})")

    def _reproduce(self, ctx: TargetContext, lib: Library, version: str, source: str) -> list[str]:
        steps = []
        evidence = lib.evidence.get(version, [])
        runtime = next((e for e in evidence if e.method == "runtime"), None)
        if runtime is not None:
            expression = runtime.detail or sorted(lib.runtime.get(version, {""}))[0]
            spec = next((k for k in jsruntime.libraries() if k.name == lib.name), None)
            detect = spec.raw.get("detect") if spec else None
            line = (
                f"Open {runtime.url} in a private window with extensions off and run in the "
                f"DevTools console (top frame selected): {expression}"
            )
            if detect:
                line += f" (typeof {detect} should not be 'undefined')"
            steps.append(line)
        wappalyzer = next((e for e in evidence if e.method == WAPPALYZER_JS), None)
        if runtime is None and wappalyzer is not None:
            steps.append(
                f"Open {wappalyzer.url} in a private window with extensions off and run in the "
                f"DevTools console (top frame selected): {wappalyzer.detail}"
            )
        ranked = sorted(
            (e for e in evidence if e.method not in ("runtime", WAPPALYZER_JS)),
            key=lambda e: (e.method == "CDN URL", not e.fresh),
        )
        if ranked:
            ev = ranked[0]
            if ctx.client.scope.is_target(httpx.URL(ev.url)):
                curl = ctx.curl(ev.url, "-s")
            else:
                curl = f"curl -s '{ev.url}'"
            if ev.method == "file hash":
                steps.append(f"{curl} | sha1sum  # expect {ev.detail.removeprefix('SHA-1 ')}")
            elif ev.method == "CDN URL":
                steps.append(f"{curl} | head -c 400")
            elif ev.method == FILE_NAME and not ev.fresh:
                name = httpx.URL(ev.url).path.rsplit("/", 1)[-1]
                steps.append(f"{ctx.curl(ev.page or ctx.target, '-s')} | grep -oF {_quote(name)}")
            elif ev.method in (URL_VERSION, FILE_NAME):
                steps.append(f"{curl} | grep -oF {_quote(ev.fresh or version)}")
            else:
                steps.append(f"{curl} | grep -oF {_quote(ev.fresh or ev.detail)}")
        return steps or [f"Open {source} in a browser and check the library version"]

    def _findings(
        self,
        ctx: TargetContext,
        lib: Library,
        version: str,
        vulns,
        eol: str | None,
        outdated: bool,
        latest: str | None,
        source: str,
        check: Check | None = None,
        cves_from: str | None = "online",
        problems: list[Problem] | None = None,
        info: PackageInfo | None = None,
    ) -> list[Finding]:
        reproduce = self._reproduce(ctx, lib, version, source)
        page = download_page(lib.npm, info)
        method = lib.method(version)
        out: list[Finding] = []
        confirmed = check is None or check.confirmed
        seen = self._seen(lib, version, check)
        unconfirmed_why = (
            "Not raised at {level} because the version is only in the file's name and nothing "
            "in the file states it. Confirm the version; if it matches, report at {level}."
            if _name_only(lib, version)
            else "Not raised at {level} because the detection could not be reproduced on a second "
            "check. Confirm the version with the reproduce steps; if it matches, report at {level}."
        )
        confirm_step = "Confirm the version with the reproduce steps before reporting."
        # What a clean result means depends on whether anything checked this version.
        no_match = {
            "online": "No known vulnerability matched",
            "offline": "No known vulnerability matched in the RetireJS data bundled with "
            "ProbeGoblin (offline, as no online source could be reached)",
            None: "Known vulnerabilities were not checked, as no vulnerability source could be "
            "reached",
        }.get(cves_from, "No known vulnerability matched")
        if vulns:
            lines = []
            for vuln in sorted(vulns, key=lambda v: -(v.cvss_score or 0))[:MAX_CVES_SHOWN]:
                parts = [vuln.label]
                if vuln.cvss_score is not None:
                    parts.append(f"CVSS {vuln.cvss_score}")
                elif vuln.severity:
                    parts.append(vuln.severity.title())
                parts.append(f"affected {vuln.affected}")
                if vuln.fixed:
                    parts.append(f"fixed in {vuln.fixed}")
                if vuln.epss is not None:
                    parts.append(f"EPSS {vuln.epss:.3f}")
                if vuln.kev:
                    parts.append("CISA KEV")
                parts.append("/".join(vuln.sources))
                summary = " ".join(vuln.summary.split())
                if len(summary) > MAX_SUMMARY:
                    summary = summary[: MAX_SUMMARY - 3].rstrip() + "..."
                lines.append("  ".join(parts) + (f"\n    {summary}" if summary else ""))
            if len(vulns) > MAX_CVES_SHOWN:
                lines.append(f"and {len(vulns) - MAX_CVES_SHOWN} more")
            fixes = [v.fixed for v in vulns if v.fixed]
            target = max(fixes, key=versions.sort_key) if fixes else None
            level = vuln_level(vulns)
            if problems is not None:
                problems.append(
                    Problem(
                        lib.name,
                        version,
                        source,
                        latest,
                        eol,
                        list(vulns),
                        target,
                        cves_from,
                        confirmed,
                        level if confirmed else Status.MANUAL_CHECK,
                        reproduce,
                    )
                )
            why = (
                "The detected version is inside the published affected range. Whether "
                "each issue is exploitable depends on how the library is used. Rated "
                "from the highest CVSS score or advisory severity listed."
            )
            if cves_from == "offline":
                why += (
                    " These come from the RetireJS data bundled with ProbeGoblin, as no online "
                    "source could be reached, and may miss newer advisories."
                )
            if not confirmed:
                why += " " + unconfirmed_why.format(level=level.name)
            out.append(
                self.finding(
                    title=f"{lib.name} {version} has known vulnerabilities",
                    status=level if confirmed else Status.MANUAL_CHECK,
                    affected_url=source,
                    observed=f"Detected by {method}\n" + "\n".join(seen + lines),
                    expected=f"{target} or later" if target else None,
                    why_it_matters=why,
                    remediation=_upgrade(lib.name, target, latest, info, page),
                    reproduce=reproduce,
                    manual_steps=([] if confirmed else [confirm_step])
                    + [
                        "Check whether the application uses the affected functions before "
                        "reporting each CVE as exploitable."
                    ],
                    references=[
                        f"https://osv.dev/vulnerability/{v.id}"
                        for v in vulns
                        if not v.id.startswith("retirejs:")
                    ][:3],
                )
            )
        elif outdated or (eol and eol.startswith("EOL")):
            end_of_life = bool(eol and eol.startswith("EOL"))
            level = Status.LOW if end_of_life else Status.INFO
            why = f"{no_match}. Older releases miss fixes and stop receiving security updates."
            status = level
            if not confirmed and level != Status.INFO:
                status = Status.MANUAL_CHECK
                why += " " + unconfirmed_why.format(level=level.name)
            if problems is not None:
                problems.append(
                    Problem(
                        lib.name,
                        version,
                        source,
                        latest,
                        eol,
                        [],
                        None,
                        cves_from,
                        confirmed,
                        status,
                        reproduce,
                    )
                )
            out.append(
                self.finding(
                    title=f"{lib.name} {version} is "
                    + ("end of life" if end_of_life else "outdated"),
                    status=status,
                    affected_url=source,
                    observed=f"Detected {version} by {method}; latest {latest or 'unknown'}"
                    + (f"; {eol}" if eol else "")
                    + "".join(f"\n{line}" for line in seen),
                    why_it_matters=why,
                    remediation=_upgrade(lib.name, None, latest, info, page),
                    reproduce=reproduce,
                    manual_steps=[] if status != Status.MANUAL_CHECK else [confirm_step],
                )
            )
        elif cves_from is None:
            # Not a pass: nothing could say whether this version is vulnerable.
            out.append(
                self.finding(
                    title=f"{lib.name} {version}",
                    status=Status.NOT_ASSESSED,
                    affected_url=source,
                    observed=f"Not assessed: detected by {method}; {no_match[0].lower()}"
                    + no_match[1:]
                    + "".join(f"\n{line}" for line in seen),
                    why_it_matters="This check did not run, so the result is unknown.",
                    reproduce=reproduce,
                )
            )
        else:
            out.append(
                self.finding(
                    title=f"{lib.name} {version}",
                    status=Status.OK,
                    affected_url=source,
                    observed=f"Detected by {method}; {no_match[0].lower()}{no_match[1:]}"
                    + "".join(f"\n{line}" for line in seen),
                    why_it_matters="Check passed.",
                )
            )
        return out

    def _grouped(
        self, ctx: TargetContext, findings: list[Finding], problems: list[Problem]
    ) -> list[Finding]:
        """Every confirmed outdated, end of life or vulnerable library in one finding, written
        as a report entry: a line per library and its top advisories, the fix for each, and one
        reproduce step each. Unconfirmed ones stay their own MANUAL CHECK findings."""
        grouped = [p for p in problems if p.status in SEVERITIES]
        if not grouped:
            return findings
        rest = [
            f for f in findings if not (OUTDATED_TITLE.search(f.title) and f.status in SEVERITIES)
        ]
        grouped.sort(key=lambda p: (ORDER.index(p.status), p.name.lower()))
        lines: list[str] = []
        fixes: list[str] = []
        reproduce: list[str] = []
        for p in grouped:
            facts = []
            if p.latest:
                facts.append(f"latest {_latest_text(p.info, p.latest)}")
            if p.info and p.info.successor:
                after = f" {p.info.successor_latest}" if p.info.successor_latest else ""
                facts.append(f"replaced by {p.info.successor}{after}")
            elif p.info and p.info.deprecated:
                facts.append("deprecated by its maintainers")
            if p.fix:
                facts.append(f"fixed in {p.fix}")
            if p.eol and p.eol.startswith("EOL"):
                facts.append("end of life")
            if not p.vulns:
                facts.append("CVEs not checked" if p.cves_from is None else "no known CVEs")
            if not p.confirmed:
                facts.append("version unconfirmed")
            if p.where == "global":
                facts.append("global copy")
            elif p.global_version:
                facts.append(f"global copy is {p.global_version}")
            if p.siblings:
                facts.append("also loaded: " + ", ".join(p.siblings))
            lines.append(
                f"{p.name} {p.version} in {self._short(ctx, p.source)}"
                + (f" ({', '.join(facts)})" if facts else "")
            )
            ranked = sorted(p.vulns, key=_advisory_order)
            width = max((len(v.label) for v in ranked[:CVES_PER_LIBRARY]), default=0)
            for vuln in ranked[:CVES_PER_LIBRARY]:
                level = vuln_level([vuln]).name
                score = f" {vuln.cvss_score:g}" if vuln.cvss_score is not None else ""
                lines.append(
                    f"  {vuln.label.ljust(width)}  {(level + score).ljust(11)} "
                    f"{_short_summary(vuln.summary)}"
                )
            if len(ranked) > CVES_PER_LIBRARY:
                lines.append(
                    f"  and {len(ranked) - CVES_PER_LIBRARY} more "
                    "(see the JavaScript library CVEs table)"
                )
            fixes.append(_upgrade(p.name, p.fix, p.latest, p.info, p.page))
            files = [c for c in p.reproduce if c.startswith("curl")]
            reproduce.append((files or p.reproduce)[0])
        why = (
            "Each library is older than its latest release. Those with advisories are inside a "
            "published affected range; whether each issue is exploitable depends on how the "
            "library is used. Raised at the worst level among them, from the highest CVSS score "
            "or advisory severity."
        )
        if any(p.cves_from == "offline" for p in grouped):
            why += (
                " Some advisories come from the RetireJS data bundled with ProbeGoblin, as no "
                "online source could be reached, and may miss newer ones."
            )
        references = [
            f"https://osv.dev/vulnerability/{v.id}"
            for p in grouped
            for v in sorted(p.vulns, key=lambda v: -(v.cvss_score or 0))
            if not v.id.startswith("retirejs:")
        ]
        report_rows = _library_rows(grouped)
        finding = self.finding(
            title="Outdated JavaScript libraries",
            status=worst([p.status for p in grouped]),
            affected_url=grouped[0].source,
            observed="\n".join(lines),
            why_it_matters=why,
            remediation="\n".join(fixes),
            reproduce=list(dict.fromkeys(reproduce)),
            manual_steps=[
                "Check whether the application uses the affected functions before reporting "
                "each advisory as exploitable."
            ],
            references=list(dict.fromkeys(references))[:5],
            markdown=markdown.table(
                ["Library", "Installed version", "Latest version", "CVEs"], report_rows
            ),
        )
        return [finding, *rest]

    @staticmethod
    def _short(ctx: TargetContext, url: str) -> str:
        """The path for the target's own files, the full URL for anything else."""
        try:
            parsed = httpx.URL(url)
        except (httpx.InvalidURL, ValueError):
            return url
        if ctx.client.scope.is_target(parsed):
            return parsed.raw_path.decode("ascii", "replace") or "/"
        return url

    @staticmethod
    def _cve_rows(problems: list[Problem]) -> list[list[str]]:
        rows = []
        for p in sorted(problems, key=lambda p: (p.name.lower(), p.version)):
            for v in sorted(p.vulns, key=_advisory_order):
                rows.append(
                    [
                        p.name,
                        p.version + ("" if p.confirmed else " (unconfirmed)"),
                        v.label,
                        vuln_level([v]).name,
                        f"{v.cvss_score:g}" if v.cvss_score is not None else "-",
                        v.affected or "-",
                        v.fixed or "-",
                        f"{v.epss:.3f}" if v.epss is not None else "-",
                        "yes" if v.kev else "-",
                        "/".join(v.sources),
                    ]
                )
        return rows

    @staticmethod
    def _seen(lib: Library, version: str, check: Check | None) -> list[str]:
        """What matched at scan time, then what the second look found."""
        lines = [
            f"Matched in {ev.url}: {ev.detail}"
            for ev in lib.evidence.get(version, [])
            if ev.method not in ("runtime", "CDN URL", URL_VERSION, FILE_NAME, WAPPALYZER_JS)
        ]
        if check is None:
            return lines
        if not check.confirmed and _name_only(lib, version):
            lines.append("Unconfirmed: the version is only in the file's name")
        elif not check.confirmed:
            lines.append("Unconfirmed: the detection could not be reproduced on a second check")
        lines += [f"Confirmed: {line}" for line in check.good]
        lines += [f"Not confirmed: {line}" for line in check.notes]
        return lines

    async def _dangling(self, ctx: TargetContext) -> list[Finding]:
        """Third-party script hosts that no longer resolve. DNS only."""
        pages: dict[str, tuple[str, str]] = {}  # host -> (script URL, page)
        refs = list(ctx.store.third_party_scripts)
        for page in getattr(ctx.browser, "pages", None) or []:
            if page.dom:
                info = parse_html(page.dom)
                base = info.base_url(page.final_url or page.url)
                refs += [(base, s.src) for s in info.scripts]
        for page_url, src in refs:
            try:
                url = httpx.URL(page_url).join(src)
            except (httpx.InvalidURL, ValueError):
                continue
            if url.scheme not in ("http", "https") or not url.host:
                continue
            if url.host.lower() == ctx.host.lower() or _is_ip(url.host):
                continue
            pages.setdefault(url.host.lower(), (str(url), page_url))
        if not pages:
            return []
        hosts = list(pages)[:MAX_DNS_HOSTS]
        title = "DNS for third-party script hosts"
        try:
            found = await dnscheck.lookup_all(hosts)
        except Exception as exc:  # no resolver configured, or one that cannot be trusted
            return [self.not_assessed(ctx.target, title, str(exc) or type(exc).__name__)]
        out: list[Finding] = []
        failed = [
            f"{h} ({found[h].detail or 'lookup failed'})"
            for h in hosts
            if found[h].state == "error"
        ]
        if failed:
            out.append(self.not_assessed(ctx.target, title, ", ".join(failed[:5])))
        for host in hosts:
            item = found[host]
            script, page_url = pages[host]
            reproduce = [f"dig +short {host}", f"dig {host} | grep status"]
            if item.state == "unregistered":
                out.append(
                    self.finding(
                        title="Script loaded from an unregistered domain",
                        status=Status.HIGH,
                        affected_url=page_url,
                        observed=f"{script}\n{host}: {item.detail}; {item.domain} is not "
                        "registered",
                        why_it_matters=(
                            f"Anyone who registers {item.domain} can serve script that runs on "
                            "this site with full access to the page, its users' sessions and "
                            "anything they type."
                        ),
                        remediation=(
                            "Remove the script tag, or host the file yourself. If the domain is "
                            "yours, renew it."
                        ),
                        reproduce=reproduce + [f"whois {item.domain}"],
                        manual_steps=[
                            f"Confirm with whois or a registrar search that {item.domain} can be "
                            "registered. Do not register it without the client's agreement."
                        ],
                    )
                )
            elif item.state == "missing_host":
                out.append(
                    self.finding(
                        title="Script host does not resolve",
                        status=Status.INFO,
                        affected_url=page_url,
                        observed=f"{script}\n{host}: {item.detail}",
                        why_it_matters=(
                            "The script cannot load, so the page may be missing functionality. "
                            "If the name is a CNAME to a deleted cloud resource, it may be "
                            "possible to claim it."
                        ),
                        remediation="Remove the script tag or fix the DNS record.",
                        reproduce=reproduce,
                    )
                )
        return out

    def _coverage(self, ctx: TargetContext) -> list[Finding]:
        """Say which scripts were never looked at, so a short library list is not mistaken for
        a complete one."""
        store = ctx.store
        lines = []
        if not store.js_done and store.limit_reason:
            lines.append(f"Same-host scripts were not fetched: {store.limit_reason}")
        skipped = store.js_wanted - ctx.settings.max_js_files
        if skipped > 0:
            lines.append(
                f"{skipped} of {store.js_wanted} same-host scripts not fetched (max_js_files "
                f"is {ctx.settings.max_js_files} in the config file)"
            )
        if store.js_failed:
            shown = ", ".join(store.js_failed[:5])
            more = len(store.js_failed) - 5
            noun = "script" if len(store.js_failed) == 1 else "scripts"
            lines.append(
                f"{len(store.js_failed)} same-host {noun} failed: {shown}"
                + (f" and {more} more" if more > 0 else "")
            )
        if not lines:
            return []
        return [
            self.finding(
                title="Some JavaScript files not scanned",
                status=Status.NOT_ASSESSED,
                affected_url=ctx.target,
                observed="\n".join(lines),
                why_it_matters=(
                    "Libraries only in these files were not looked for. Scripts the browser "
                    "loaded are still scanned, so this matters most when the browser did not run."
                ),
                manual_steps=[
                    "Load the page in a browser and check DevTools > Sources for vendor bundles "
                    "and their version banners."
                ],
            )
        ]

    def _sri(self, ctx: TargetContext) -> list[Finding]:
        missing: list[str] = []
        page_for: dict[str, str] = {}
        for page in ctx.store.html_pages():
            info = ctx.store.info(page)
            if info is None:
                continue
            for script in info.scripts:
                try:
                    url = httpx.URL(ctx.store.base_url(page)).join(script.src)
                except (httpx.InvalidURL, ValueError):
                    continue
                if url.scheme not in ("http", "https") or ctx.client.scope.is_target(url):
                    continue
                if not script.integrity and str(url) not in missing:
                    missing.append(str(url))
                    page_for[str(url)] = page.final_url or page.url
        if not missing:
            return []
        first_page = page_for[missing[0]]
        return [
            self.finding(
                title="Third-party scripts without Subresource Integrity",
                status=Status.INFO,
                affected_url=first_page,
                observed="\n".join(missing[:15]),
                why_it_matters=(
                    "If the third-party host is compromised, altered script runs on this site. "
                    "SRI is only practical for fixed, versioned files."
                ),
                remediation="Add integrity and crossorigin attributes to versioned third-party "
                "scripts.",
                reproduce=[ctx.curl(first_page, "-s") + " | grep -oE '<script[^>]+src=[^>]+>'"],
            )
        ]


def _short_summary(summary: str) -> str:
    """An advisory summary cut to one short line at a word boundary."""
    text = " ".join((summary or "").split())
    if len(text) <= SHORT_SUMMARY:
        return text
    cut = text[: SHORT_SUMMARY - 3].rsplit(" ", 1)[0].rstrip(",.;:")
    return cut + "..."


def _advisory_order(vuln) -> tuple:
    """Worst level first, then the highest CVSS score, then by name."""
    return (ORDER.index(vuln_level([vuln])), -(vuln.cvss_score or 0), vuln.label)


def _latest_text(info: PackageInfo | None, latest: str) -> str:
    """The latest release with where it came from when that is not npm's own package."""
    text = latest + (" or later" if info and info.at_least else "")
    if info and info.source not in ("npm", "none"):
        text += f" ({info.source})"
    return text


def _upgrade(
    name: str, fix: str | None, latest: str | None, info: PackageInfo | None, page: str | None
) -> str:
    """One library's line in Fix, ending with where to get it. The fixed version and the latest
    are both named, as the fix is often in the release line already in use."""
    newest = f"{latest}{' or later' if info and info.at_least else ''}" if latest else ""
    if info and info.successor:
        after = f" (latest {info.successor_latest})" if info.successor_latest else ""
        line = f"move to {info.successor}{after}"
    elif info and info.deprecated:
        fixed = f", known vulnerabilities fixed in {fix}" if fix else ""
        line = f"move to a maintained alternative (deprecated{fixed})"
    elif fix:
        line = f"upgrade to {fix} or later" + (f" (latest {newest})" if newest else "")
    elif newest:
        line = f"plan an upgrade to {newest}"
    else:
        line = "move to a supported release"
    return f"{name}: {line}" + (f": {page}" if page else "")


def _latest_label(info: PackageInfo | None) -> str:
    """Latest cell of the JavaScript libraries table: release, date and source."""
    if info is None:
        return "-"
    if not info.latest:
        why = f" ({info.note})" if info.note else ""
        return f"Unknown{why}" if info.source != "npm" else "-"
    where = ", ".join(x for x in (info.latest_date, info.source) if x)
    text = info.latest + (" or later" if info.at_least else "") + f" ({where})"
    if info.successor:
        after = f" {info.successor_latest}" if info.successor_latest else ""
        text += f"; replaced by {info.successor}{after}"
    elif info.deprecated:
        text += "; deprecated"
    if info.note:
        text += f"; {info.note}"
    return text


def _latest_cell(problem: Problem) -> str:
    """The latest release, Unsupported when the installed line is end of life, or what replaced
    the package."""
    info = problem.info
    if info and info.successor:
        after = f" {info.successor_latest}" if info.successor_latest else ""
        return f"Replaced by {info.successor}{after}"
    if problem.eol and problem.eol.startswith("EOL"):
        return f"Unsupported (latest {problem.latest})" if problem.latest else "Unsupported"
    if info and info.deprecated:
        return f"Deprecated (latest {problem.latest})" if problem.latest else "Deprecated"
    if problem.latest:
        return problem.latest + (" or later" if info and info.at_least else "")
    return "Unknown"


def _cve_cell(problem: Problem) -> str:
    """Every CVE for the installed version, worst first; advisories without a CVE are counted."""
    if not problem.vulns:
        return "CVEs not checked" if problem.cves_from is None else "None known"
    ranked = sorted(problem.vulns, key=_advisory_order)
    ids = list(dict.fromkeys(c for v in ranked for c in v.cves))
    ids += [v.id for v in ranked if not v.cves and not v.id.startswith("retirejs:")]
    without = sum(1 for v in ranked if not v.cves and v.id.startswith("retirejs:"))
    if without:
        ids.append(f"{without} advisor{'y' if without == 1 else 'ies'} without a CVE")
    return ", ".join(ids)


def _library_rows(problems: list[Problem]) -> list[list[str]]:
    """One row per library. A library loaded in several versions lists each with where it
    lives, and its latest and CVE cells say which version each part is about."""
    by_name: dict[str, list[Problem]] = {}
    for p in problems:
        by_name.setdefault(p.name, []).append(p)
    rows = []
    for name, copies in by_name.items():
        if len(copies) == 1 and not copies[0].siblings:
            p = copies[0]
            rows.append([name, p.version, _latest_cell(p), _cve_cell(p)])
            continue
        installed = [f"{p.version} ({p.where})" if p.where else p.version for p in copies]
        installed += copies[0].siblings
        latest = {_latest_cell(p) for p in copies}
        latest_cell = (
            latest.pop()
            if len(latest) == 1
            else "; ".join(f"{p.version}: {_latest_cell(p)}" for p in copies)
        )
        cves = "; ".join(f"{p.version}: {_cve_cell(p)}" for p in copies)
        rows.append([name, ", ".join(installed), latest_cell, cves])
    return rows
