"""URLs from a --urls file (Burp's "Copy URLs in this host", for example) that apply to a
target. Sends nothing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from probegoblin.core.config import Settings
from probegoblin.core.http_client import Scope

# Files with nothing to check. JavaScript is not here: listed scripts are scanned as scripts.
ASSET_EXT = re.compile(
    r"\.(css|png|jpe?g|gif|svg|ico|bmp|tiff?|webp|avif|woff2?|ttf|otf|eot|map|"
    r"mp3|mp4|webm|ogg|wav|pdf)$",
    re.I,
)
SCRIPT_EXT = re.compile(r"\.m?js$", re.I)


@dataclass
class UrlPick:
    """What a --urls file gives one target, and what was left out."""

    pages: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)  # fetched with the page's scripts
    unsafe: list[str] = field(default_factory=list)
    other_hosts: int = 0
    invalid: int = 0
    assets: int = 0
    duplicates: int = 0
    over_limit: int = 0

    @property
    def total(self) -> int:
        left_out = self.other_hosts + self.invalid + self.assets + self.duplicates
        return len(self.pages) + len(self.scripts) + len(self.unsafe) + self.over_limit + left_out

    def summary(self) -> str:
        """One line for pre-flight: how many are used and why the rest are not."""
        text = f"{len(self.pages)} of {self.total} URLs requested"
        if self.scripts:
            text += f", {len(self.scripts)} scanned as JavaScript"
        left_out = [
            ("other host, port or scheme", self.other_hosts),
            ("duplicate", self.duplicates),
            ("static file", self.assets),
            ("unsafe_url_words", len(self.unsafe)),
            ("over max_urls", self.over_limit),
            ("not a URL", self.invalid),
        ]
        shown = [f"{count} {why}" for why, count in left_out if count]
        return text + (f". Ignored: {', '.join(shown)}" if shown else "")


def pick_urls(settings: Settings, target: str) -> UrlPick:
    """Same scheme, host and port only, without duplicates, static files or unsafe words."""
    pick = UrlPick()
    scope = Scope.from_url(target)
    seen: set[str] = {str(httpx.URL(target).copy_with(fragment=None))}
    for raw in settings.url_list:
        try:
            url = httpx.URL(raw).copy_with(fragment=None)
        except (httpx.InvalidURL, ValueError):
            pick.invalid += 1
            continue
        if url.scheme not in ("http", "https") or not url.host or url.userinfo:
            pick.invalid += 1
        elif not scope.is_target(url):
            pick.other_hosts += 1
        elif str(url) in seen:
            pick.duplicates += 1
        else:
            seen.add(str(url))
            if ASSET_EXT.search(url.path):
                pick.assets += 1
            elif settings.unsafe_url(url):
                pick.unsafe.append(str(url))
            elif SCRIPT_EXT.search(url.path):
                pick.scripts.append(str(url))
            elif len(pick.pages) >= settings.max_urls:
                pick.over_limit += 1
            else:
                pick.pages.append(str(url))
    return pick
