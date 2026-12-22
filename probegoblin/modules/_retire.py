"""Static JS library detection with the RetireJS repository (RetireJS/retire.js, Apache-2.0)."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from probegoblin.core import datafiles
from probegoblin.core.external import find_tool, run_tool

VERSION = r"[0-9][0-9.a-z_\-]+"
VERSION_MARK = "§§version§§"
# A version that must end a certain way: (§§version§§)(?<=X). Python only takes a lookbehind of
# fixed width, so it is written as a version that ends in X instead.
VERSION_ENDING = re.compile(re.escape(f"({VERSION_MARK})(?<=") + r"((?:[^()\\]|\\.)*)\)")
# Whole files: vendor bundles concatenate many libraries, often well past the first few
# hundred KB. Fetches are already capped at max_js_bytes (5 MB by default).
MAX_SCAN_CHARS = 8 * 1024 * 1024
# RetireJS names that differ from the npm package.
NPM_NAMES = {
    "angularjs": "angular",
    "jquery-ui-dialog": "jquery-ui",
    "jquery-ui-autocomplete": "jquery-ui",
    "jquery-ui-tooltip": "jquery-ui",
    "jquery.prettyPhoto": None,
    "ember": "ember-source",
    "vue": "vue",
    "react": "react",
    "dont check": None,
}
METHODS = {
    "uri": "CDN URL",
    "filename": "filename",
    "filecontent": "version banner",
    "filecontentreplace": "code signature",
    "hashes": "file hash",
}


# Signs that a match has run from one bundled module into the next, so the banner and the
# version it pairs may belong to different libraries.
BOUNDARY = re.compile(
    r"__webpack_require__|/\*{3}/|module\.exports|\bexports\.\w+\s*=|webpackChunk|"
    r"\bdefine\(|node_modules/"
)
PORT = re.compile(r"^(\w+://[^/?#]*):\d+(?=[/?#]|$)")
SNIPPET_BEFORE = 50
SNIPPET_AFTER = 30


@dataclass
class StaticHit:
    library: str
    npm: str | None
    version: str
    method: str
    source: str
    # What matched, on one line, so `grep -F` finds it in the file: banner text, or a hash.
    evidence: str = ""


def snippet(text: str, start: int, end: int) -> str:
    """Up to a line's worth of text around start..end, never crossing a line break."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    line_end = len(text) if line_end == -1 else line_end
    end = min(end, line_end)
    low = max(line_start, start - SNIPPET_BEFORE)
    high = min(line_end, end + SNIPPET_AFTER)
    return text[low:high].strip()


@dataclass
class Rule:
    library: str
    npm: str | None
    kind: str
    regex: re.Pattern
    replacement: str | None = None


def _compile(pattern: str) -> re.Pattern | None:
    """The pattern in Python's syntax, or None when it cannot be written that way."""
    pattern = VERSION_ENDING.sub(lambda m: rf"((?=[0-9])[0-9.a-z_\-]*?{m.group(1)})", pattern)
    try:
        return re.compile(pattern.replace(VERSION_MARK, VERSION))
    except re.error:
        return None


def uncompiled(data: dict) -> list[str]:
    """Libraries with a pattern Python cannot run, so `probegoblin update` can say so."""
    out = []
    for library, entry in data.items():
        extractors = entry.get("extractors", {})
        patterns = [
            p for kind in ("uri", "filename", "filecontent") for p in extractors.get(kind, [])
        ]
        for spec in extractors.get("filecontentreplace", []):
            match = REPLACE_SPEC.fullmatch(spec)
            patterns.append(match.group(1) if match else "(")
        if any(_compile(p) is None for p in patterns):
            out.append(library)
    return out


# Format: /regex/replacement/
REPLACE_SPEC = re.compile(r"/(.*)/(.*)/")


@lru_cache(maxsize=1)
def rules() -> tuple[list[Rule], dict[str, tuple[str, str | None, str]]]:
    data = json.loads(datafiles.read_text("retirejs/jsrepository.json"))
    out: list[Rule] = []
    hashes: dict[str, tuple[str, str | None, str]] = {}
    for library, entry in data.items():
        if library == "retire-example":
            continue
        npm = entry.get("npmname") or NPM_NAMES.get(library, library)
        extractors = entry.get("extractors", {})
        for kind in ("uri", "filename", "filecontent"):
            for pattern in extractors.get(kind, []):
                compiled = _compile(pattern)
                if compiled:
                    out.append(Rule(library, npm, kind, compiled))
        for spec in extractors.get("filecontentreplace", []):
            match = REPLACE_SPEC.fullmatch(spec)
            if match:
                compiled = _compile(match.group(1))
                if compiled:
                    out.append(Rule(library, npm, "filecontentreplace", compiled, match.group(2)))
        for digest, version in (extractors.get("hashes") or {}).items():
            hashes[digest] = (library, npm, version)
    return out, hashes


def npm_name(library: str) -> str | None:
    """npm package of a library RetireJS names, or None when it has none."""
    known = next((rule for rule in rules()[0] if rule.library == library), None)
    return known.npm if known else NPM_NAMES.get(library, library)


def validate(text: str) -> None:
    data = json.loads(text)
    if not isinstance(data, dict) or "jquery" not in data:
        raise ValueError("not a RetireJS repository")
    for entry in data.values():
        if not isinstance(entry, dict) or "extractors" not in entry:
            raise ValueError("entry without extractors")


def scan_url(url: str) -> list[StaticHit]:
    hits = []
    filename = url.split("?")[0].rsplit("/", 1)[-1]
    portless = PORT.sub(r"\1", url)  # https://host:8443/js/select2.js is not Select2 8443
    for rule in rules()[0]:
        if rule.kind == "uri":
            match = rule.regex.search(portless)
        elif rule.kind == "filename":
            match = rule.regex.search(filename)
        else:
            continue
        if match and match.groups():
            hits.append(
                StaticHit(rule.library, rule.npm, match.group(1), METHODS[rule.kind], url, url)
            )
    return hits


def scan_content(url: str, text: str, raw: bytes | None = None) -> list[StaticHit]:
    hits = []
    sample = text[:MAX_SCAN_CHARS]
    for rule in rules()[0]:
        if rule.kind == "filecontent":
            match = rule.regex.search(sample)
            if not match or not match.groups():
                continue
            if "[\\s\\S]" in rule.regex.pattern and BOUNDARY.search(match.group(0)):
                continue
            hits.append(
                StaticHit(
                    rule.library,
                    rule.npm,
                    match.group(1),
                    METHODS[rule.kind],
                    url,
                    snippet(sample, match.start(1), match.end(1)),
                )
            )
        elif rule.kind == "filecontentreplace":
            match = rule.regex.search(sample)
            if match:
                version = match.expand((rule.replacement or "").replace("$", "\\"))
                hits.append(
                    StaticHit(
                        rule.library,
                        rule.npm,
                        version,
                        METHODS[rule.kind],
                        url,
                        snippet(sample, match.start(), match.end()),
                    )
                )
    digest = hashlib.sha1(raw if raw is not None else text.encode("utf-8")).hexdigest()
    known = rules()[1].get(digest)
    if known:
        hits.append(
            StaticHit(known[0], known[1], known[2], METHODS["hashes"], url, f"SHA-1 {digest}")
        )
    return hits


# Offline vulnerability data: the same RetireJS file, used when the online sources fail.

OFFLINE_SOURCE = "RetireJS (offline)"


@lru_cache(maxsize=1)
def _by_npm() -> dict[str, list[tuple[str, dict]]]:
    data = json.loads(datafiles.read_text("retirejs/jsrepository.json"))
    out: dict[str, list[tuple[str, dict]]] = {}
    for library, entry in data.items():
        if library == "retire-example" or not entry.get("vulnerabilities"):
            continue
        npm = entry.get("npmname") or NPM_NAMES.get(library, library)
        if npm:
            out.setdefault(npm, []).append((library, entry))
    return out


def knows(npm: str) -> bool:
    """RetireJS has vulnerability data for this package."""
    return npm in _by_npm()


def vulnerabilities(npm: str, version: str) -> list:
    """RetireJS advisories whose range covers this version, as OSV-style records."""
    from probegoblin.intelligence import versions
    from probegoblin.intelligence.osv import Vuln

    found: list[Vuln] = []
    for library, entry in _by_npm().get(npm, []):
        for index, item in enumerate(entry["vulnerabilities"]):
            low, high = item.get("atOrAbove"), item.get("below")
            above = versions.compare(version, low) if low else 0
            below = versions.compare(version, high) if high else -1
            if above is None or below is None or above < 0 or below >= 0:
                continue  # outside the range, or a version that cannot be compared
            ids = item.get("identifiers") or {}
            cves = list(ids.get("CVE") or [])
            key = ids.get("githubID") or (cves[0] if cves else f"retirejs:{library}:{index}")
            if any(key in v.keys or set(cves) & v.keys for v in found):
                continue
            affected = " ".join(
                part for part in (f">={low}" if low else "", f"<{high}" if high else "") if part
            )
            found.append(
                Vuln(
                    id=key,
                    cves=cves,
                    summary=(ids.get("summary") or "").strip(),
                    affected=affected or "all versions",
                    # A "below" of 2.999.999 means no fixed release (end of life).
                    fixed=high if high and "999" not in high else None,
                    severity=(item.get("severity") or "").upper() or None,
                    sources=[OFFLINE_SOURCE],
                )
            )
    return found


# The retire command, when it is installed: a second opinion that also reads minified code.

TOOL_METHOD = "retire.js"
VULNERABLE_EXIT = 13  # retire's exit code for "vulnerable libraries found", not a failure


def parse_tool(text: str, urls: dict[str, str]) -> list[StaticHit]:
    """retire's JSON report as hits. urls: file name in the scanned folder -> script URL."""
    data = json.loads(text)
    files = data.get("data", []) if isinstance(data, dict) else data
    hits: dict[tuple[str, str, str], StaticHit] = {}
    for file in files:
        url = urls.get(re.split(r"[\\/]", str(file.get("file", "")))[-1])
        for item in file.get("results", []) if url else []:
            library, version = str(item.get("component", "")), str(item.get("version", ""))
            if not library or not version or url is None:
                continue
            npm = item.get("npmname") or npm_name(library)
            hits.setdefault(
                (url, npm or library, version), StaticHit(library, npm, version, TOOL_METHOD, url)
            )
    return list(hits.values())


async def run_retire(scripts: list[tuple[str, str]], limit: int) -> tuple[list[StaticHit], str]:
    """Scan (URL, text) scripts with the retire command. Returns the hits, and why there are
    none when it did not run. The files get neutral names, so only content is matched."""
    path = find_tool("retire")
    if path is None:
        return [], "retire not installed (npm install -g retire)"
    with tempfile.TemporaryDirectory(prefix="probegoblin-") as tmp:
        folder, report = Path(tmp) / "scripts", Path(tmp) / "retire.json"
        folder.mkdir()
        urls = {}
        for number, (url, text) in enumerate(scripts, start=1):
            name = f"script-{number:03d}.js"
            (folder / name).write_text(text, "utf-8", errors="replace")
            urls[name] = url
        argv = [path, "--deep", "--verbose", "--jspath", str(folder)]
        argv += ["--outputformat", "json", "--outputpath", str(report)]
        try:
            run = await run_tool(argv, limit)
        except OSError as exc:
            return [], f"retire failed to start: {exc}"
        if run.timed_out:
            return [], f"retire timed out after {limit} seconds"
        try:
            hits = parse_tool(report.read_text("utf-8"), urls)
        except (OSError, ValueError, AttributeError):
            lines = (run.stderr + "\n" + run.stdout).strip().splitlines()
            detail = f": {lines[0][:160]}" if lines else ""
            return [], f"retire exited with code {run.returncode} and no report{detail}"
        if run.returncode not in (0, VULNERABLE_EXIT) and not hits:
            return [], f"retire exited with code {run.returncode}"
        return hits, ""
