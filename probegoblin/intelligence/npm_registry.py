"""npm registry: latest stable version, release dates and deprecation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote

from probegoblin.intelligence import versions
from probegoblin.intelligence.cache import IntelClient, SourceError

API = "https://registry.npmjs.org"
STABLE = re.compile(r"^\d+(\.\d+)*$")


@dataclass
class PackageInfo:
    latest: str | None
    latest_date: str | None
    version_date: str | None
    source: str = "npm"  # where latest came from, shown beside it
    at_least: bool = False  # latest is a known release, not necessarily the newest
    deprecated: str = ""  # the package's own deprecation message, on its latest release
    successor: str | None = None  # npm package that replaced this one
    successor_latest: str | None = None
    note: str = ""  # why latest comes from somewhere other than npm


async def info(client: IntelClient, package: str, version: str | None) -> PackageInfo | None:
    url = f"{API}/{quote(package, safe='@')}"
    try:
        data = await client.json("npm", url, not_found=None)
    except SourceError as exc:
        if "too large" not in str(exc):
            raise
        # Packages with thousands of releases (next, firebase): the latest release on its own.
        manifest = await client.json("npm", f"{url}/latest", not_found=None)
        if not isinstance(manifest, dict) or not manifest.get("version"):
            return None
        return PackageInfo(
            latest=manifest["version"],
            latest_date=None,
            version_date=None,
            deprecated=str(manifest.get("deprecated") or ""),
        )
    if not isinstance(data, dict):
        return None
    tags = data.get("dist-tags") or {}
    releases = data.get("versions") or {}
    latest = tags.get("latest")
    if latest and not STABLE.match(latest):  # a pre-release tagged latest (pickadate 5.0.0-alpha)
        stable = [v for v in releases if STABLE.match(v)]
        latest = max(stable, key=versions.sort_key) if stable else latest
    times = data.get("time") or {}
    manifest = releases.get(latest) if latest else None
    return PackageInfo(
        latest=latest,
        latest_date=(times.get(latest) or "")[:10] or None,
        version_date=(times.get(version) or "")[:10] or None if version else None,
        deprecated=str((manifest or {}).get("deprecated") or ""),
    )
