"""Library names and versions stated in a script's own banner comments.

A name and a version count only together, from one comment: "Owl Carousel v2.3.4", or a name on
the first line and a "Version: 5.0.3" line of its own below it. Anything a banner says about
another library (requires, includes, based on) or about a licence is left out."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from probegoblin.core import jsruntime
from probegoblin.modules import _fingerprints as fingerprints
from probegoblin.modules import _retire

MAX_COMMENT = 4096  # longer comments are documentation, not banners
MAX_OPENING = 12  # comments read before the first line of code
MAX_INSIDE = 400  # banners read inside one bundle

VERSION = (
    r"v?(?P<version>\d+\.\d+(?:\.\d+){0,2}"
    r"(?:-(?:alpha|beta|rc|pre|dev|next)[\w.]*)?)(?![\w.]*\d)"
)
# "Magnific Popup - v1.1.0 - 2016-02-20", "bootbox.js [v4.4.0]", "typeahead.js 0.11.1"
INLINE = re.compile(
    r"^(?P<name>[A-Za-z][^|\[\](){}<>;]*?)[\s,:]*(?:\s[-\u2013\u2014])?\s*[\[(]?\s*"
    r"(?:version|ver\.?)?\s*:?\s*" + VERSION,
    re.I,
)
# "version: 5.5.2", "@version 2.3.4", "Version: 5.0.3 (2020-01-01)"
LABELLED = re.compile(
    r"^(?P<at>@)?(?:version|ver)\b\s*(?P<colon>[:=])?\s*" + VERSION + r"(?P<rest>.*)$", re.I
)
ALONE = re.compile(r"^" + VERSION.replace("v?", "v", 1) + r"$", re.I)  # a line of just "v2.4.0"
TITLE_END = re.compile(r"\s*(?:$|[-|(\[,;*\])\u2013\u2014]|\d|https?:|build\b)", re.I)
YEAR = re.compile(r"^(?:19|20)\d\d\.")
# Lines about something other than the library the banner belongs to.
OTHER = re.compile(
    r"^(?:@?requires?\b|depend(?:s|enc\w+)?\b|(?:it |this )?(?:also )?(?:includ(?:es?|ing)|"
    r"contains?|bundl(?:es?|ed|ing)|embed(?:s|ded)?)\b|based\b|port(?:ed)?\b|fork(?:ed)?\b|uses?\b|using\b|compatible|tested|works\b|supports?\b|needs?\b|"
    r"(?:dual[- ])?licen[cs]|@licen[cs]e\s+\S*(?:mit|apache|bsd|gpl)|released under|available|"
    r"copyright|\(c\)|\u00a9|@(?:author|see|link|copyright|project|preserve$)|authors?\b|"
    r"https?:|www\.|date\b|build\b)",
    re.I,
)
# In a name, these say the version belongs to something else: "Foo plugin for jQuery 1.7".
NOT_A_NAME = re.compile(
    r"\b(?:for|makes|about|the|an?|this|see|in|at|only|added|new|requires?|needs|with|on|by|under|licen[cs]ed?|copyright|based|includes?|"
    r"and up|"
    r"compatible|supports?|since|until|from|versions?|of|some|when|if|is|to|ecmascript|es|node|"
    r"ie|http)\b",
    re.I,
)
# File names a build gives its own output, not a library.
BUILD_NAMES = {"main", "app", "bundle", "vendor", "vendors", "index", "script", "scripts"}
BUILD_NAMES |= {"common", "runtime", "polyfills", "custom", "theme", "site", "core", "plugins"}
# Library names that are ordinary words: only with the ".js" the library writes itself.
PLAIN_WORDS = {"store", "paper", "three", "two", "list", "page", "tone", "fuse", "can", "head"}
PLAIN_WORDS |= {"matter", "lazy", "glide", "chai", "karma", "marked", "enquire", "dynamics"}
# Components that only ship inside another library, whose own banner is the one that matters.
COMPONENTS = {"sizzle", "sizzlecssselectorengine"}
TAG = re.compile(r"^@(?:name|summary|file|fileoverview|overview|module|title|description)\b[\s:]*")
FILE_SUFFIX = re.compile(r"(?:[.-](?:min|bundle|pkgd|slim|umd|all|js|full))+$", re.I)
EXTRA_WORDS = re.compile(
    r"[\s,-]*(?:javascript library|js library|library|jquery plugin|packaged)$", re.I
)


@dataclass
class Banner:
    name: str  # as the banner writes it
    npm: str | None
    display: str
    version: str
    evidence: str  # the line that states the version, so grep -F finds it


def _comments(text: str) -> list[str]:
    """Opening comments, then /*! ... */ and @license or @preserve comments inside."""
    out: list[str] = []
    seen: set[int] = set()
    index = 0
    gap = re.compile(r"(?:[\s\ufeff;]|['\"]use strict['\"])*")
    for _ in range(MAX_OPENING):
        found = gap.match(text, index)
        index = found.end() if found else index
        block = re.compile(r"(?://[^\n]*(?:\n[ \t]*|$))+").match(text, index)
        if block:  # "//     Underscore.js 1.9.1"
            out.append(block.group(0))
            index = block.end()
            continue
        if not text.startswith("/*", index):
            break
        end = text.find("*/", index + 2)
        if end == -1:
            break
        seen.add(index)
        out.append(text[index:end])
        index = end + 2
    starts = [m.start() for m in re.finditer(r"/\*!", text)]
    for mark in re.finditer(r"@(?:license|preserve|version)\b", text):
        start = text.rfind("/*", max(0, mark.start() - MAX_COMMENT), mark.start())
        if start != -1 and text.find("*/", start, mark.start()) == -1:
            starts.append(start)
    for start in sorted(set(starts) - seen)[:MAX_INSIDE]:
        end = text.find("*/", start + 2)
        if end != -1:
            out.append(text[start:end])
    return [c for c in out if len(c) <= MAX_COMMENT]


def _lines(comment: str) -> list[tuple[str, str]]:
    """(cleaned line, line as written) without the comment's own asterisks."""
    out = []
    for raw in comment.splitlines():
        line = re.sub(r"^\s*(?:/\*+!?|//+!?|\*+(?!/))?\s*", "", raw)
        line = re.sub(r"^!?\s*@(?:preserve|license)\b\s*", "", line).strip(" \t*!=-")
        line = TAG.sub("", line)
        if line:
            out.append((line, raw.strip()))
    return out


def _normal(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


@lru_cache(maxsize=1)
def _known() -> dict[str, tuple[str | None, str]]:
    """Normalised name -> (npm package, display name), from ProbeGoblin's curated names only."""
    out: dict[str, tuple[str | None, str]] = {}

    def add(name: str, npm: str | None, display: str) -> None:
        for form in (name, FILE_SUFFIX.sub("", name)):
            out.setdefault(_normal(form), (npm, display))

    data = fingerprints.name_map()
    for spec in jsruntime.libraries():
        add(spec.name, spec.npm, spec.name)
    for table in ("banner", "npm"):
        for name, npm in data.get(table, {}).items():
            add(name, npm, name)
    for alias in data.get("alias", {}):
        add(alias, *fingerprints.wappalyzer_package(alias, "1"))
    for rule in _retire.rules()[0]:
        add(rule.library, rule.npm, rule.library)
    for npm, display in [value for value in out.values() if value[0]]:
        assert npm is not None
        if not npm.startswith("@"):
            add(npm, npm, display)
    return out


def _identify(name: str, version: str) -> tuple[str | None, str] | None:
    """npm package and display name for a banner's name. The package is None when ProbeGoblin
    has no mapping for it, and the whole result None when it does not read as a library."""
    name = name.strip(" .,:*!-\u2013\u2014\"'")
    base = name.rsplit("/", 1)[-1] if "/" in name and " " not in name else name
    known = _known()
    if _normal(base) in COMPONENTS:
        return None
    bare = re.sub(r"^jquery[\s.-]+", "", base, flags=re.I)  # "jQuery FlexSlider"
    for form in (base, EXTRA_WORDS.sub("", base), bare):
        for shape in (form, FILE_SUFFIX.sub("", form)):
            key = _normal(shape)
            if key in fingerprints.split_names():
                return fingerprints.wappalyzer_package(fingerprints.split_names()[key], version)
            if key in known and (key not in PLAIN_WORDS or ".js" in base.lower()):
                return known[key]
    words = base.split()
    plain = _normal(FILE_SUFFIX.sub("", base))
    if not 1 <= len(words) <= 4 or len(base) > 40 or len(plain) < 3 or plain in BUILD_NAMES:
        return None
    if NOT_A_NAME.search(base) or plain in PLAIN_WORDS:
        return None
    return None, base


def _read(comment: str) -> Banner | None:
    title: str | None = None
    previous = ""
    for line, raw in _lines(comment):
        if OTHER.match(line):
            previous = line
            continue
        labelled = LABELLED.match(line)
        alone = ALONE.match(line)
        if alone and title:
            found = _identify(title, alone.group("version"))
            return _found(title, found, alone.group("version"), raw) if found else None
        if labelled:
            rest = labelled.group("rest").strip()
            # "Licensed under the Apache License,\n Version 2.0" is the licence's version.
            licence = "licen" in rest.lower() or (
                "licen" in previous.lower() and not labelled.group("colon")
            )
            if title and not licence and not (labelled.group("at") is None and len(rest) > 30):
                found = _identify(title, labelled.group("version"))
                if found:
                    return _found(title, found, labelled.group("version"), raw)
            previous = line
            continue
        previous = line
        if title is not None or line.startswith("@"):
            continue  # only the first line names the library
        inline = INLINE.match(line)
        if inline and not YEAR.match(inline.group("version")):
            name = inline.group("name").strip()
            if NOT_A_NAME.search(name) and _normal(name) not in _known():
                return None
            found = _identify(name, inline.group("version"))
            if found and found[0] is None and not TITLE_END.match(line[inline.end() :]):
                return None  # a sentence, not a title: "Fixed Foo 1.2 on older phones"
            return _found(name, found, inline.group("version"), raw) if found else None
        # "Bootbox.js - alert, confirm, prompt", "Lodash <https://lodash.com/>"
        title = re.split(r"\s+[-|\u2013\u2014]\s+|\s*[|<(\[]|:\s|,\s", line, maxsplit=1)[0].strip()
    return None


def _found(title: str, found: tuple[str | None, str], version: str, raw: str) -> Banner:
    at = raw.find(version)
    return Banner(title, *found, version, _retire.snippet(raw, at, at + len(version)))


def part_of(name: str, library: str) -> bool:
    """A banner naming a piece of a library: "Swiper React", "Bootstrap alert.js"."""
    return _normal(name).startswith(_normal(FILE_SUFFIX.sub("", library)))


# "slick-1.8.1.min.js", "jquery.fancybox-3.5.7.js", "bootstrap@4.6.2"
NAMED = re.compile(
    r"^(?P<name>[A-Za-z][\w.@ -]*?)[-_.@ ]v?(?P<version>\d+\.\d+(?:\.\d+)*"
    r"(?:-(?:alpha|beta|rc|pre|dev)[\w.]*?)?)"
    r"(?:[-_.](?:min|bundle|pkgd|slim|umd|all|full|prod|production|pack|packed|custom))*$",
    re.I,
)
PLAIN_VERSION = re.compile(r"^v?(\d+\.\d+(?:\.\d+)*(?:-[\w.]+)?)$")


def _library(name: str) -> tuple[str | None, str] | None:
    """The library a file or folder is named after, from ProbeGoblin's curated names only."""
    bare = FILE_SUFFIX.sub("", name)
    for form in (bare, re.sub(r"^jquery[.-]", "", bare, flags=re.I)):
        key = _normal(form)
        if key in _known() and key not in PLAIN_WORDS:
            return _known()[key]
    return None


def named_version(url: str) -> tuple[str, str, str] | None:
    """(npm package, display name, version) when a script's own file name states its version
    (slick-1.8.1.min.js), or the folder of the same name above it does (slick/1.8.1/slick.js,
    slick@1.8.1/slick.min.js). A version anywhere else in the URL is not the library's."""
    parts = [unquote(p) for p in urlsplit(url).path.split("/") if p]
    if not parts or not parts[-1].lower().endswith((".js", ".mjs")):
        return None
    stem = re.sub(r"\.m?js$", "", parts[-1], flags=re.I)
    own = NAMED.match(stem)
    library = _library(own.group("name") if own else stem)
    if library is None or library[0] is None:
        return None
    if own:
        return library[0], library[1], own.group("version")
    for index, folder in enumerate(parts[:-1]):
        named = NAMED.match(folder)
        if named and _library(named.group("name")) == library:
            return library[0], library[1], named.group("version")
        after = PLAIN_VERSION.match(parts[index + 1])
        if after and _library(folder) == library:
            return library[0], library[1], after.group(1)
    return None


def read_banners(text: str) -> list[Banner]:
    """Every library a script's banners name with a version, once each."""
    out: dict[tuple[str, str], Banner] = {}
    for comment in _comments(text):
        banner = _read(comment)
        if banner is not None:
            out.setdefault(((banner.npm or banner.display).lower(), banner.version), banner)
    return list(out.values())
