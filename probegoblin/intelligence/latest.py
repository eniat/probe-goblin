"""A library's latest release from the source that publishes it: the npm registry for most,
GitHub for projects whose npm package is not their own, as listed in latest_sources.toml."""

from __future__ import annotations

import os
import re
import tomllib
from functools import lru_cache

from probegoblin.core import datafiles
from probegoblin.intelligence import npm_registry, versions
from probegoblin.intelligence.cache import IntelClient, SourceError
from probegoblin.intelligence.npm_registry import PackageInfo

GITHUB = "https://api.github.com/repos"
NPM_PAGE = "https://www.npmjs.com/package"
TAGS_PER_PAGE = 100
MAX_TAG_PAGES = 30  # GitHub lists tags by name, not date: the newest can be on any page
# A release tag: v1.2.3, 1.2.3 or 3.0.2-RELEASE; not 2.0.0-rc1 or 1.0-beta
TAG = re.compile(r"^v?(\d+(?:\.\d+)+)(?:[-_.]?(?:release|final|ga))?$", re.I)


@lru_cache(maxsize=1)
def sources() -> dict[str, dict]:
    return tomllib.loads(datafiles.read_text("latest_sources.toml"))


def download_page(package: str | None, found: PackageInfo | None = None) -> str | None:
    """The page a person opens to get the latest release: the project's own download page when
    latest_sources.toml names one, else the source info() read. found is what info() gave. A
    replaced package gives its successor's page. None when there is nowhere to send them: no
    public release list, or deprecated with nothing named to replace it."""
    source = sources().get(package or "", {})
    if not package:
        return None
    if source.get("successor"):
        return download_page(source["successor"])
    if found is not None and found.deprecated:
        return None
    if source.get("download"):
        return str(source["download"])
    if source.get("none"):
        return None
    if source.get("github"):
        # Only a release has a date. A project that only tags has an empty releases page.
        page = "releases" if found is not None and found.latest_date else "tags"
        return f"https://github.com/{source['github']}/{page}"
    if source.get("url"):
        return str(source["url"])
    return f"{NPM_PAGE}/{source.get('npm') or package}"


async def info(client: IntelClient, package: str, version: str | None) -> PackageInfo | None:
    source = sources().get(package)
    if source is None:
        return await npm_registry.info(client, package, version)
    note = source.get("note", "")
    if source.get("none"):
        return PackageInfo(None, None, None, source="none", note=note)
    if source.get("at_least"):
        checked = f", checked {source['checked']}" if source.get("checked") else ""
        return PackageInfo(
            source["at_least"],
            None,
            None,
            source=f"{source['url']}{checked}",
            at_least=True,
            note=note,
        )
    if source.get("github"):
        try:
            found = await github(client, source["github"])
        except SourceError as exc:  # any page failed: unknown, never a partial answer
            failed = f"lookup failed: {exc}"
            return PackageInfo(
                None,
                None,
                None,
                source=f"GitHub {source['github']}",
                note=f"{note}; {failed}" if note else failed,
            )
        if found is None:  # the repository moved or has no release: unknown, never a guess
            return PackageInfo(None, None, None, source=f"GitHub {source['github']}", note=note)
        latest, date = found
        return PackageInfo(latest, date, None, source=f"GitHub {source['github']}", note=note)
    if source.get("npm"):
        found_npm = await npm_registry.info(client, source["npm"], version)
        if found_npm is not None:
            found_npm.source = f"npm {source['npm']}"
            found_npm.note = note
        return found_npm
    base = await npm_registry.info(client, package, version)
    if base is not None and source.get("successor"):
        after = await npm_registry.info(client, source["successor"], None)
        base.successor = source["successor"]
        base.successor_latest = after.latest if after else None
        base.note = note
    return base


async def github(client: IntelClient, repo: str) -> tuple[str, str | None] | None:
    """(version, date) of the newest release, else of the highest version tag."""
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):  # optional: a higher rate limit
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    release = await client.json(
        "GitHub releases", f"{GITHUB}/{repo}/releases/latest", headers=headers, not_found=None
    )
    if isinstance(release, dict) and not release.get("prerelease"):
        found = TAG.match(str(release.get("tag_name") or ""))
        if found:
            return found.group(1), (release.get("published_at") or "")[:10] or None
    tags: list = []
    for page in range(1, MAX_TAG_PAGES + 1):
        batch = await client.json(
            "GitHub releases",
            f"{GITHUB}/{repo}/tags",
            headers=headers,
            params={"per_page": str(TAGS_PER_PAGE), "page": str(page)},
        )
        if batch is None and page == 1:  # no such repository
            return None
        if not isinstance(batch, list):
            raise SourceError(f"api.github.com gave no tag list for {repo} page {page}")
        tags.extend(batch)
        if len(batch) < TAGS_PER_PAGE:
            break
    names = [TAG.match(str(t.get("name") or "")) for t in tags if isinstance(t, dict)]
    found_versions = [m.group(1) for m in names if m]
    if not found_versions:
        return None
    return max(found_versions, key=versions.sort_key), None
