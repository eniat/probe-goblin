"""DisclosureGoblin: exposed files, tech-specific paths, error pages, source maps, security.txt."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache

import httpx

from probegoblin.core import datafiles
from probegoblin.core.context import TargetContext
from probegoblin.core.htmlparse import parse_html
from probegoblin.core.models import Finding, ModuleResult, Page, Status
from probegoblin.core.registry import Goblin
from probegoblin.core.secrets import redact_text
from probegoblin.modules._errors import error_findings, one_per_title

READ_BYTES = 4096
# Files that need more than the first 4 KB to be recognised, or to find a password in them.
LONG_READ_BYTES = 64 * 1024
LONG_READS = ("package_json", "composer_lock", "docker_compose")
# An overlong or truncated UTF-8 sequence: frameworks that decode it badly show a debug page.
MALFORMED_PATH = "/%c0"
MAP_BYTES = 1024
MAX_SOURCE_MAPS = 10
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,})\s*=(.*)$", re.M)


@dataclass
class Check:
    title: str
    status: Status
    why: str
    fix: str
    detail: str = ""


def _text(page: Page) -> str:
    return page.text


# Checks that come with a "confirm in Burp" manual step.
PROBLEMS = (Status.CRITICAL, Status.HIGH, Status.MEDIUM, Status.LOW, Status.MANUAL_CHECK)


def _json(page: Page):
    try:
        return json.loads(page.body)
    except (ValueError, UnicodeDecodeError):
        return None


def redact_env(text: str) -> str:
    return ENV_LINE.sub(lambda m: f"{m.group(1)}={m.group(2).strip()[:4]}...", text)


def excerpt(page: Page, limit: int = 300) -> str:
    text = page.body[:limit].decode("utf-8", "replace")
    text = redact_text(redact_env(text))
    text = "".join(ch if ch.isprintable() or ch in "\n\t" else "." for ch in text)
    return text.strip()


# Confirmation rules: return a Check when the content proves the exposure, else None.


def c_git(page: Page) -> Check | None:
    text = _text(page).strip()
    if text.startswith("ref: refs/") or re.fullmatch(r"[0-9a-f]{40}", text):
        return Check(
            "Git repository exposed",
            Status.HIGH,
            "The .git directory is served, so source code and history can usually be rebuilt.",
            "Block access to /.git at the web server and remove it from the web root.",
            text[:60],
        )
    return None


def c_env(page: Page) -> Check | None:
    if page.is_html:
        return None
    lines = ENV_LINE.findall(_text(page))
    if len(lines) >= 2:
        names = ", ".join(name for name, _ in lines[:8])
        return Check(
            ".env file exposed",
            Status.HIGH,
            "Environment files usually hold database passwords, API keys and app secrets.",
            "Remove .env from the web root, block dotfiles, and rotate every secret in it.",
            f"{len(lines)} KEY=value lines: {names}",
        )
    return None


def c_ds_store(page: Page) -> Check | None:
    if page.body.startswith(b"\x00\x00\x00\x01Bud1"):
        return Check(
            ".DS_Store file exposed",
            Status.LOW,
            "macOS folder metadata lists file and folder names in the directory.",
            "Delete .DS_Store files from the web root and block dotfiles.",
        )
    return None


def _marker(
    title: str, status: Status, markers: list[str], why: str, fix: str
) -> Callable[[Page], Check | None]:
    def rule(page: Page) -> Check | None:
        text = _text(page)
        if any(m.lower() in text.lower() for m in markers):
            return Check(title, status, why, fix)
        return None

    return rule


def c_phpinfo(page: Page) -> Check | None:
    text = _text(page)
    if "phpinfo()" in text or ("PHP Version" in text and "PHP License" in text):
        version = re.search(r"PHP Version\s*(?:</[^>]+>\s*<[^>]+>)?\s*([\d.]+)", text)
        return Check(
            "phpinfo() page exposed",
            Status.LOW,
            "Shows the PHP version, configuration, loaded modules, paths and environment.",
            "Remove the file from production.",
            f"PHP {version.group(1)}" if version else "",
        )
    return None


def c_web_config(page: Page) -> Check | None:
    if "<configuration" in _text(page) and not page.is_html:
        return Check(
            "web.config exposed",
            Status.HIGH,
            "IIS configuration can contain connection strings and machine keys.",
            "Block access to web.config (IIS blocks it by default).",
        )
    return None


def c_crossdomain(page: Page) -> Check | None:
    text = _text(page)
    if "<cross-domain-policy" not in text:
        return None
    if re.search(r"<allow-access-from[^>]+domain=[\"']\*[\"']", text):
        return Check(
            "crossdomain.xml allows any domain",
            Status.LOW,
            "Flash and some legacy clients would let any site read responses.",
            "Restrict allow-access-from to trusted domains, or remove the file.",
        )
    return Check(
        "crossdomain.xml present",
        Status.INFO,
        "Restricted policy; listed domains are trusted by legacy clients.",
        "Remove the file if nothing uses it.",
        excerpt(page, 200),
    )


def c_clientaccess(page: Page) -> Check | None:
    text = _text(page)
    if "<access-policy" not in text:
        return None
    if re.search(r"<domain[^>]+uri=[\"']\*[\"']", text):
        return Check(
            "clientaccesspolicy.xml allows any domain",
            Status.LOW,
            "Silverlight clients from any site could read responses.",
            "Restrict the policy to trusted domains, or remove the file.",
        )
    return Check(
        "clientaccesspolicy.xml present",
        Status.INFO,
        "Restricted policy.",
        "Remove the file if nothing uses it.",
    )


def c_zip(page: Page) -> Check | None:
    if page.body.startswith(b"PK\x03\x04"):
        size = page.header("content-length")
        return Check(
            "Backup archive downloadable",
            Status.HIGH,
            "Archives in the web root often contain source code or data.",
            "Remove backup files from the web root.",
            f"ZIP signature confirmed (first 4 KB read only){f', {size} bytes' if size else ''}",
        )
    return None


def c_wp_users(page: Page) -> Check | None:
    data = _json(page)
    if isinstance(data, list) and data and all(isinstance(u, dict) for u in data):
        slugs = [
            str(u.get("slug") or u.get("name")) for u in data if u.get("slug") or u.get("name")
        ]
        if slugs:
            return Check(
                "WordPress users listed by the REST API",
                Status.LOW,
                "Usernames help password guessing against wp-login.php and XML-RPC.",
                "Restrict /wp-json/wp/v2/users to authenticated users.",
                f"{len(slugs)} users in the first 4 KB: {', '.join(slugs[:3])}",
            )
    return None


def c_xmlrpc(page: Page) -> Check | None:
    if "XML-RPC server accepts POST requests only" in _text(page):
        return Check(
            "WordPress XML-RPC enabled",
            Status.LOW,
            "XML-RPC allows many login attempts per request and pingbacks. Not tested (POST).",
            "Disable XML-RPC if it is not used.",
        )
    return None


def c_php_log(page: Page) -> Check | None:
    if re.search(r"PHP (Fatal error|Warning|Notice|Deprecated|Parse error)", _text(page)):
        return Check(
            "WordPress debug log exposed",
            Status.MEDIUM,
            "PHP logs reveal file paths, plugin names and sometimes data.",
            "Set WP_DEBUG_LOG off or move the log outside the web root.",
        )
    return None


def c_drupal_changelog(page: Page) -> Check | None:
    match = re.search(r"Drupal (\d+\.\d+(?:\.\d+)?)", _text(page))
    if match and not page.is_html:
        return Check(
            "Drupal changelog exposes the version",
            Status.LOW,
            "The exact Drupal version can be matched against known vulnerabilities.",
            "Block or remove CHANGELOG.txt.",
            f"Drupal {match.group(1)}",
        )
    return None


def c_joomla_manifest(page: Page) -> Check | None:
    match = re.search(r"<version>([\d.]+)</version>", _text(page))
    if match and "joomla" in _text(page).lower():
        return Check(
            "Joomla manifest exposes the version",
            Status.LOW,
            "The exact Joomla version can be matched against known vulnerabilities.",
            "Block access to /administrator/manifests/.",
            f"Joomla {match.group(1)}",
        )
    return None


def c_actuator_index(page: Page) -> Check | None:
    data = _json(page)
    if isinstance(data, dict) and isinstance(data.get("_links"), dict):
        names = sorted(k for k in data["_links"] if k != "self")
        return Check(
            "Spring Boot Actuator endpoints exposed",
            Status.MEDIUM,
            "Actuator endpoints can reveal configuration, environment, mappings and heap dumps.",
            "Expose only health (without details) and require authentication for the rest.",
            f"Endpoints: {', '.join(names[:15])}",
        )
    return None


def c_actuator_health(page: Page) -> Check | None:
    data = _json(page)
    if isinstance(data, dict) and "status" in data:
        detailed = "components" in data or "details" in data
        return Check(
            "Spring Boot health endpoint" + (" shows component details" if detailed else ""),
            Status.LOW if detailed else Status.INFO,
            (
                "Component details reveal databases, disk and downstream services."
                if detailed
                else "Health status only. Common and usually intended."
            ),
            "Set management.endpoint.health.show-details=never for anonymous users.",
            f"status {data.get('status')}" + (", component details present" if detailed else ""),
        )
    return None


def c_actuator_env(page: Page) -> Check | None:
    data = _json(page)
    text = _text(page)
    if (isinstance(data, dict) and "propertySources" in data) or '"propertySources"' in text:
        return Check(
            "Spring Boot environment endpoint exposed",
            Status.HIGH,
            "/actuator/env lists configuration properties, which can include credentials.",
            "Disable or protect the env endpoint.",
        )
    return None


def c_heapdump(page: Page) -> Check | None:
    ctype = page.content_type
    if (
        page.status == 200
        and not page.is_html
        and ("octet-stream" in ctype or "hprof" in ctype or not ctype)
    ):
        size = page.header("content-length")
        return Check(
            "Spring Boot heap dump downloadable",
            Status.CRITICAL,
            "A heap dump holds memory contents: sessions, credentials and keys. Checked with "
            "HEAD only, nothing was downloaded.",
            "Disable the heapdump endpoint.",
            f"HEAD 200, Content-Type {ctype or 'none'}" + (f", {size} bytes" if size else ""),
        )
    return None


def c_ignition(page: Page) -> Check | None:
    data = _json(page)
    if isinstance(data, dict) and "can_execute_commands" in data:
        return Check(
            "Laravel Ignition exposed",
            Status.HIGH,
            "Ignition runs in debug mode. Older Ignition versions are affected by "
            "CVE-2021-3129 (remote code execution).",
            "Set APP_DEBUG=false and remove Ignition from production.",
            f"can_execute_commands: {data['can_execute_commands']}",
        )
    return None


def c_laravel_log(page: Page) -> Check | None:
    if re.search(
        r"^\[\d{4}-\d{2}-\d{2}[ T][\d:]+\] \w+\.(ERROR|INFO|WARNING|DEBUG)", _text(page), re.M
    ):
        return Check(
            "Laravel log file exposed",
            Status.MEDIUM,
            "Application logs reveal stack traces, paths and sometimes data or secrets.",
            "Serve only the public directory, never storage/.",
        )
    return None


def c_metrics(page: Page) -> Check | None:
    names = re.findall(r"^# (?:HELP|TYPE) ([a-zA-Z_:][\w:]*) \S", _text(page), re.M)
    if names and not page.is_html:
        shown = list(dict.fromkeys(names))
        return Check(
            "Prometheus metrics exposed",
            Status.LOW,
            "Metrics reveal internal route names, versions, traffic and user counts.",
            "Serve /metrics on an internal port, or restrict it to the monitoring system.",
            f"{len(shown)} metrics in the first 4 KB: {', '.join(shown[:8])}",
        )
    return None


def c_svn(page: Page) -> Check | None:
    if page.body.startswith(b"SQLite format 3\x00"):
        return Check(
            "Subversion repository exposed",
            Status.MEDIUM,
            "wc.db lists every file in the working copy, and .svn/pristine usually serves "
            "their source.",
            "Block access to /.svn at the web server and remove it from the web root.",
            "SQLite 3 header confirmed (first 4 KB read only)",
        )
    return None


# Requirements Mercurial writes to .hg/requires, one per line.
HG_REQUIREMENTS = {
    "revlogv1",
    "revlogv2",
    "store",
    "fncache",
    "dotencode",
    "generaldelta",
    "sparserevlog",
    "share-safe",
    "dirstate-v2",
    "persistent-nodemap",
}


def c_hg(page: Page) -> Check | None:
    lines = [line.strip() for line in _text(page).splitlines() if line.strip()]
    plain = all(re.fullmatch(r"[\w.+-]+(=\S*)?", line) for line in lines)
    if lines and plain and HG_REQUIREMENTS & set(lines):
        return Check(
            "Mercurial repository exposed",
            Status.MEDIUM,
            "The .hg directory is served, so source code and history can usually be rebuilt.",
            "Block access to /.hg at the web server and remove it from the web root.",
            f"Requirements: {', '.join(lines[:10])}",
        )
    return None


def c_pprof(page: Page) -> Check | None:
    text = _text(page)
    if "/debug/pprof/" in text and "goroutine" in text and "heap" in text:
        return Check(
            "Go pprof debug endpoint exposed",
            Status.MEDIUM,
            "Profiles show source paths, command line arguments and memory, and a CPU profile "
            "can be requested repeatedly to slow the server.",
            "Do not import net/http/pprof on the public server, or bind it to localhost.",
            "Profile index with goroutine and heap profiles",
        )
    return None


def json_prefix(page: Page) -> dict:
    """The top-level members of a JSON object, up to where the read stopped, so a file longer
    than the read limit is still checked as JSON. Empty when it is not a JSON object."""
    data = _json(page)
    if data is not None:
        return data if isinstance(data, dict) else {}
    text = _text(page).lstrip("\ufeff \r\n\t")
    if not page.truncated or not text.startswith("{"):
        return {}
    decoder = json.JSONDecoder()
    found: dict = {}
    index = 1
    try:
        while True:
            index += len(text[index:]) - len(text[index:].lstrip(" \r\n\t,"))
            key, index = decoder.raw_decode(text, index)
            index = text.index(":", index) + 1
            index += len(text[index:]) - len(text[index:].lstrip())
            found[key] = None  # the key is there even when its value was cut off
            found[key], index = decoder.raw_decode(text, index)
    except (ValueError, TypeError):
        return found


def c_composer_lock(page: Page) -> Check | None:
    data = json_prefix(page)
    if "packages" in data and ("content-hash" in data or "hash" in data):
        packages = data["packages"] if isinstance(data["packages"], list) else []
        return Check(
            "composer.lock exposed",
            Status.LOW,
            "Lists every PHP dependency with its exact version, ready to match against known "
            "vulnerabilities.",
            "Serve only the public directory, or block composer.lock at the web server.",
            f"{len(packages)} packages with versions" if packages else "Package list confirmed",
        )
    return None


def c_package_json(page: Page) -> Check | None:
    data = json_prefix(page)
    parts = [k for k in ("dependencies", "devDependencies", "scripts") if data.get(k)]
    if ("name" in data or "version" in data) and parts:
        label = " ".join(str(data[k]) for k in ("name", "version") if data.get(k))
        counts = ", ".join(f"{len(data[k])} {k}" if isinstance(data[k], dict) else k for k in parts)
        return Check(
            "package.json exposed",
            Status.LOW,
            "Lists the application's Node.js dependencies, versions and scripts, ready to match "
            "against known vulnerabilities.",
            "Serve only the built files, not the project directory.",
            f"{label or 'unnamed'}: {counts}",
        )
    return None


COMPOSE_SERVICES = re.compile(r"^services:\s*(#.*)?$", re.M)
COMPOSE_KEYS = re.compile(r"^\s+(image|build|ports|environment|volumes|container_name):", re.M)
# A password or key written out: not a ${VARIABLE}, a _FILE path or an on/off switch.
COMPOSE_SECRET = re.compile(
    r"^[ \t]*-?[ \t]*[\"']?([\w.-]*(?:PASSWORD|PASSWD|(?<![A-Z])PASS(?![A-Z])|SECRET|TOKEN|"
    r"API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)(?:[_-](?!FILE)\w+)?)[\"']?[ \t]*[:=][ \t]*"
    r"[\"']?([^\s\"'#]+)",
    re.I | re.M,
)
SETTING_NAME = re.compile(r"expir|ttl|length|timeout|lifetime|_url$|algorithm", re.I)
COMPOSE_URL_LOGIN = re.compile(r"\b\w[\w+.-]*://[^\s:/@]+:([^\s:/@$]+)@")
NOT_A_SECRET = re.compile(r"^(\$\{?\w+\}?|\$\{\w+:?\?.*|true|false|yes|no|on|off|null|\d)$", re.I)


def c_docker_compose(page: Page) -> Check | None:
    text = _text(page)
    if page.is_html or not (COMPOSE_SERVICES.search(text) and COMPOSE_KEYS.search(text)):
        return None
    secrets = [
        f"{name}={_hide(value)}"
        for name, value in COMPOSE_SECRET.findall(text)
        if not NOT_A_SECRET.match(value) and not SETTING_NAME.search(name)
    ]
    secrets += [f"password in a URL {_hide(v)}" for v in COMPOSE_URL_LOGIN.findall(text)]
    secrets = list(dict.fromkeys(secrets))
    images = list(dict.fromkeys(re.findall(r"^\s+image:\s*[\"']?([^\s\"']+)", text, re.M)))
    detail = f"Images: {', '.join(images[:8])}" if images else "Services section confirmed"
    if secrets:
        detail += f"\nPasswords or keys: {', '.join(secrets[:8])}"
        if len(secrets) > 8:
            detail += f" and {len(secrets) - 8} more"
    return Check(
        "docker-compose.yml exposed",
        Status.HIGH if secrets else Status.MEDIUM,
        (
            "Holds passwords or keys anyone can read, and shows the services, ports and images "
            "behind the application."
            if secrets
            else "Shows the services, ports, images and settings behind the application."
        ),
        "Remove the file from the web root"
        + (", and change every password and key in it." if secrets else "."),
        detail,
    )


def _hide(value: str) -> str:
    """Shorter than the usual mask: passwords in these files are often a single short word."""
    return f"{value[:2]}...({len(value)} chars)" if len(value) > 8 else f"...({len(value)} chars)"


def c_dockerfile(page: Page) -> Check | None:
    text = _text(page)
    base = re.search(r"^FROM\s+(?:--\S+\s+)?(\S+)", text, re.M | re.I)
    step = re.search(r"^(RUN|COPY|ADD|CMD|ENTRYPOINT|WORKDIR|EXPOSE)\s+\S", text, re.M)
    if base and step and not page.is_html:
        return Check(
            "Dockerfile exposed",
            Status.LOW,
            "Shows the base image, installed packages, file layout and build steps.",
            "Remove the file from the web root.",
            f"Base image {base.group(1)}",
        )
    return None


RULES: dict[str, Callable[[Page], Check | None]] = {
    "git": c_git,
    "env": c_env,
    "ds_store": c_ds_store,
    "server_status": _marker(
        "Apache server-status exposed",
        Status.LOW,
        ["Apache Server Status for"],
        "Lists current requests, client IPs and URLs being served.",
        "Restrict /server-status to localhost or admin networks.",
    ),
    "server_info": _marker(
        "Apache server-info exposed",
        Status.LOW,
        ["Apache Server Information"],
        "Shows the full Apache configuration and modules.",
        "Disable mod_info or restrict it.",
    ),
    "phpinfo": c_phpinfo,
    "web_config": c_web_config,
    "crossdomain": c_crossdomain,
    "clientaccess": c_clientaccess,
    "zip": c_zip,
    "metrics": c_metrics,
    "svn": c_svn,
    "hg": c_hg,
    "pprof": c_pprof,
    "composer_lock": c_composer_lock,
    "package_json": c_package_json,
    "docker_compose": c_docker_compose,
    "dockerfile": c_dockerfile,
    "wp_users": c_wp_users,
    "xmlrpc": c_xmlrpc,
    "php_log": c_php_log,
    "drupal_changelog": c_drupal_changelog,
    "joomla_manifest": c_joomla_manifest,
    "actuator_index": c_actuator_index,
    "actuator_health": c_actuator_health,
    "actuator_env": c_actuator_env,
    "heapdump": c_heapdump,
    "ignition": c_ignition,
    "telescope": _marker(
        "Laravel Telescope exposed",
        Status.HIGH,
        ["Laravel Telescope", "telescope-app"],
        "Telescope shows requests, queries, exceptions and logs.",
        "Restrict Telescope to local environments or authorised users.",
    ),
    "laravel_log": c_laravel_log,
    "symfony_profiler": _marker(
        "Symfony profiler exposed",
        Status.HIGH,
        ["Symfony Profiler", "sf-toolbar"],
        "The profiler records requests, headers, cookies and database queries.",
        "Disable the profiler in production.",
    ),
    "symfony_dev": _marker(
        "Symfony development front controller exposed",
        Status.HIGH,
        ["sf-toolbar", "Symfony Exception", "Symfony\\Component"],
        "The dev environment runs with debug output and the profiler.",
        "Remove app_dev.php from production.",
    ),
    "elmah": _marker(
        "ELMAH error log exposed",
        Status.HIGH,
        ["Error Log for"],
        "ELMAH lists exceptions with request details, often including cookies.",
        "Restrict elmah.axd to administrators (allowRemoteAccess=false).",
    ),
    "trace_axd": _marker(
        "ASP.NET trace viewer exposed",
        Status.HIGH,
        ["Application Trace"],
        "Trace output includes request details, headers, cookies and session state.",
        'Disable tracing (<trace enabled="false">).',
    ),
}

GENERIC: dict[str, str] = {
    "/.git/HEAD": "git",
    "/.env": "env",
    "/.DS_Store": "ds_store",
    "/server-status": "server_status",
    "/server-info": "server_info",
    "/phpinfo.php": "phpinfo",
    "/info.php": "phpinfo",
    "/web.config": "web_config",
    "/crossdomain.xml": "crossdomain",
    "/clientaccesspolicy.xml": "clientaccess",
    "/backup.zip": "zip",
    "/site.zip": "zip",
    "/metrics": "metrics",
    "/.svn/wc.db": "svn",
    "/.hg/requires": "hg",
    "/debug/pprof/": "pprof",
    "/composer.lock": "composer_lock",
    "/package.json": "package_json",
    "/docker-compose.yml": "docker_compose",
    "/Dockerfile": "dockerfile",
}
SECURITY_TXT = ("/.well-known/security.txt", "/security.txt")

# Admin and management consoles: (path, product, marker that confirms a 200 is the panel).
# All raised at MEDIUM. A 401 counts as reachable; 403 and other statuses are not raised.
ADMIN_PANELS: list[tuple[str, str, str]] = [
    ("/admin", "Admin area", r"admin|log ?in|sign ?in|dashboard"),
    ("/administrator/", "Joomla administrator", r"joomla|administrator|log ?in"),
    ("/admin.php", "Admin script", r"admin|log ?in|sign ?in"),
    ("/wp-admin/", "WordPress admin", r"wp-login|wordpress"),
    ("/manager/html", "Tomcat Manager", r"tomcat"),
    ("/host-manager/html", "Tomcat Host Manager", r"tomcat"),
    ("/phpmyadmin/", "phpMyAdmin", r"phpmyadmin|pma_"),
    ("/adminer.php", "Adminer", r"adminer"),
    ("/jenkins/", "Jenkins", r"jenkins"),
    ("/console/", "WebLogic console", r"weblogic|oracle"),
    ("/jmx-console/", "JBoss JMX console", r"jboss|jmx"),
    ("/admin-console/", "JBoss admin console", r"jboss|wildfly|admin"),
    ("/system/console", "Apache Felix web console", r"felix|osgi|adobe"),
    ("/solr/", "Apache Solr admin", r"solr"),
    ("/app/kibana", "Kibana", r"kibana|elastic"),
    ("/grafana/login", "Grafana", r"grafana"),
    ("/umbraco/", "Umbraco back office", r"umbraco"),
    ("/typo3/", "TYPO3 back end", r"typo3"),
    ("/sitecore/login", "Sitecore login", r"sitecore"),
    ("/webadmin/", "Web admin", r"admin|log ?in"),
]


def admin_evidence(ctx: TargetContext, page: Page, marker: str) -> str | None:
    """Why this response is the panel, or None. A 401 asks for credentials, so the panel is
    there; a 200 must not be the catch-all page and must show a login form or the product."""
    if page.status == 401:
        challenge = page.header("www-authenticate")
        return "asks for credentials" + (f" ({challenge[:80]})" if challenge else "")
    if page.status != 200 or page.soft_404 or not page.body:
        return None
    landing = ctx.store.landing
    if landing is not None and page.body_hash == landing.body_hash:
        return None  # redirected or rewritten to the home page
    info = parse_html(page.text) if page.is_html else None
    title = info.title if info else ""
    if info and any(form.has_password for form in info.forms):
        return "login form" + (f", title {title!r}" if title else "")
    if title and re.search(marker, title, re.I):
        return f"title {title!r}"
    return None


@lru_cache(maxsize=1)
def path_packs() -> list[dict]:
    text = datafiles.read_text("path_packs.toml")
    return tomllib.loads(text).get("pack", [])


def parse_security_txt(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-----"):
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            fields.setdefault(key.strip().lower(), []).append(value.strip())
    return fields


class DisclosureGoblin(Goblin):
    name = "DisclosureGoblin"
    flag = "disclosure"
    prefix = "DSC"
    order = 100
    description = "Exposed files, tech path packs, error pages, source maps, security.txt"

    def estimate_requests(self, settings) -> int:
        packs = max(len(p["paths"]) for p in path_packs()) * 2
        fixed = MAX_SOURCE_MAPS + len(ADMIN_PANELS) + 1  # 1: the malformed URL
        return len(settings.disclosure_paths) + packs + fixed

    def plan(self, ctx: TargetContext) -> list[tuple[str, str, str, str | None]]:
        """(path, method, rule, title) to request."""
        plan: list[tuple[str, str, str, str | None]] = []
        for path in ctx.settings.disclosure_paths:
            if path in SECURITY_TXT:
                continue
            plan.append((path, "GET", GENERIC.get(path, ""), None))
        haystack = "\n".join(
            p.text[:20000] + "\n".join(f"{k}: {v}" for k, v in p.headers)
            for p in ctx.store.all_pages()
            if p.status
        )
        for pack in path_packs():
            hit = any(ctx.has_tech(t) for t in pack.get("tech", []))
            hit = hit or any(m in haystack for m in pack.get("markers", []))
            if not hit:
                continue
            for entry in pack["paths"]:
                plan.append(
                    (entry["path"], entry.get("method", "GET"), entry["check"], entry.get("title"))
                )
        return plan

    async def run(self, ctx: TargetContext) -> ModuleResult:
        result = self.result()
        root = httpx.URL(ctx.target).copy_with(path="/", query=None)
        dot_baseline = next((b.status for b in ctx.store.baselines if "/." in b.url), None)
        for path, method, rule, _title in self.plan(ctx):
            url = str(root.join(path))
            limit = LONG_READ_BYTES if rule in LONG_READS else READ_BYTES
            page = await ctx.fetch(url, self.name, method, max_bytes=limit)
            finding = self._assess_path(ctx, url, method, page, rule, dot_baseline)
            if finding:
                result.findings.append(finding)
        result.findings.extend(await self._admin_panels(ctx, root))
        result.findings.extend(await self._security_txt(ctx, root))
        result.findings.extend(await self._source_maps(ctx))
        # Stored like any other page, so the error page rules below read the response.
        await ctx.fetch(str(root.join(MALFORMED_PATH)), self.name, max_bytes=LONG_READ_BYTES)
        pages = [page for page in ctx.store.all_pages() if self._error_page_wanted(ctx, page)]
        pages.sort(key=lambda p: p.source == "baseline")
        result.findings.extend(one_per_title(error_findings(self, ctx, pages)))
        return result

    def _assess_path(
        self,
        ctx: TargetContext,
        url: str,
        method: str,
        page: Page,
        rule: str,
        dot_baseline: int | None,
    ) -> Finding | None:
        if method == "HEAD":
            reproduce = [ctx.curl(url, "-sI")]
        else:
            reproduce = [ctx.curl(url, "-s", "-r 0-1023") + " | head -c 400"]
        if page.status is None:
            return None
        if page.soft_404:
            return None
        if rule in RULES and page.status < 400:
            check = RULES[rule](page)
        elif not rule and page.ok:
            check = Check(
                f"{httpx.URL(url).path} responded",
                Status.MANUAL_CHECK,
                "A configured disclosure path returned content that differs from the "
                "not-found baseline. Content was not confirmed.",
                "Remove the file if it should not be public.",
            )
        else:
            check = None
        if check:
            observed = f"{method} {page.status}, {page.content_type or 'no content type'}"
            observed += f", {len(page.body)} bytes read"
            if check.detail:
                observed += f"\n{check.detail}"
            elif method != "HEAD" and page.body:
                observed += f"\nExcerpt: {excerpt(page, 200)}"
            return self.finding(
                title=check.title,
                status=check.status,
                affected_url=url,
                observed=observed,
                why_it_matters=check.why,
                remediation=check.fix,
                reproduce=reproduce,
                manual_steps=(
                    [
                        "Confirm the content in Burp. Do not download whole files unless the "
                        "engagement allows it."
                    ]
                    if check.status in PROBLEMS
                    else []
                ),
            )
        path = httpx.URL(url).path
        if (
            page.status == 403
            and path.split("/")[-1].startswith(".")
            and dot_baseline is not None
            and dot_baseline != 403
        ):
            return self.finding(
                title=f"{path} exists but is forbidden",
                status=Status.INFO,
                affected_url=url,
                observed=f"403 here, {dot_baseline} for a random dotfile",
                why_it_matters="The different status suggests the file exists. Access is blocked.",
                reproduce=reproduce,
            )
        return None

    async def _admin_panels(self, ctx: TargetContext, root: httpx.URL) -> list[Finding]:
        out: list[Finding] = []
        seen: set[str] = set()
        for path, product, marker in ADMIN_PANELS:
            url = str(root.join(path))
            page = await ctx.fetch(url, self.name, max_bytes=READ_BYTES * 4)
            evidence = admin_evidence(ctx, page, marker)
            final = page.final_url or url
            if evidence is None or final in seen:
                continue
            seen.add(final)
            shown = url if final == url else f"{url} -> {final}"
            out.append(
                self.finding(
                    title="Admin interface reachable",
                    status=Status.MEDIUM,
                    affected_url=url,
                    observed=f"{product} at {shown}\nStatus {page.status}: {evidence}",
                    expected="Not reachable from the tester's network",
                    why_it_matters=(
                        f"{product} is reachable from where this test ran. Anyone who gets past "
                        "its login, by guessing, reused or default credentials or a flaw in the "
                        "panel itself, gets administrative control."
                    ),
                    remediation=(
                        "Restrict the interface to admin networks or a VPN, or remove it if it "
                        "is not used."
                    ),
                    reproduce=[ctx.curl(url, "-s", "-L", "-o /dev/null", "-D -")],
                    manual_steps=[
                        "Confirm with the client whether this interface should be reachable "
                        "from here.",
                        "Test default or weak credentials only if the engagement allows it.",
                    ],
                )
            )
        return out

    async def _security_txt(self, ctx: TargetContext, root: httpx.URL) -> list[Finding]:
        found: Page | None = None
        url = str(root.join(SECURITY_TXT[0]))
        for path in SECURITY_TXT:
            candidate_url = str(root.join(path))
            page = await ctx.fetch(candidate_url, self.name, max_bytes=READ_BYTES)
            if page.ok and not page.is_html and "contact:" in page.text.lower():
                found, url = page, candidate_url
                break
        if found is None:
            return [
                self.finding(
                    title="security.txt not present",
                    status=Status.OBSERVATION,
                    affected_url=url,
                    observed="No security.txt at /.well-known/security.txt or /security.txt",
                    why_it_matters="Researchers have no published way to report vulnerabilities.",
                    remediation="Publish /.well-known/security.txt (RFC 9116).",
                    references=["https://www.rfc-editor.org/rfc/rfc9116"],
                )
            ]
        fields = parse_security_txt(found.text)
        problems: list[str] = []
        if not fields.get("contact"):
            problems.append("no Contact")
        expires = fields.get("expires", [])
        if not expires:
            problems.append("no Expires (required)")
        else:
            try:
                when = datetime.fromisoformat(expires[0].replace("Z", "+00:00"))
                if when.tzinfo is None:
                    when = when.replace(tzinfo=UTC)
                if when < datetime.now(UTC):
                    problems.append(f"expired on {expires[0]}")
            except ValueError:
                problems.append(f"Expires is not an RFC 3339 date ({expires[0]})")
            if len(expires) > 1:
                problems.append("Expires appears more than once")
        if SECURITY_TXT[0] not in url:
            problems.append("served at /security.txt instead of /.well-known/security.txt")
        summary = "\n".join(
            f"{key.title()}: {', '.join(values)}"
            for key, values in fields.items()
            if key in ("contact", "expires", "policy", "canonical", "encryption")
        )
        if problems:
            return [
                self.finding(
                    title="security.txt has problems",
                    status=Status.INFO,
                    affected_url=url,
                    observed=f"{'; '.join(problems)}\n{summary}",
                    why_it_matters="Clients may ignore or distrust an incomplete or expired file.",
                    remediation="Follow RFC 9116: Contact and Expires are required.",
                    reproduce=[ctx.curl(url, "-s")],
                    references=["https://www.rfc-editor.org/rfc/rfc9116"],
                )
            ]
        return [
            self.finding(
                title="security.txt",
                status=Status.OK,
                affected_url=url,
                observed=summary,
                why_it_matters="Check passed.",
            )
        ]

    async def _source_maps(self, ctx: TargetContext) -> list[Finding]:
        out: list[Finding] = []
        for url in ctx.store.source_maps[:MAX_SOURCE_MAPS]:
            if not ctx.client.scope.is_target(httpx.URL(url)):
                continue
            page = await ctx.fetch(url, self.name, max_bytes=MAP_BYTES)
            if not page.ok or page.is_html:
                continue
            text = page.text
            if '"version"' in text and ('"mappings"' in text or '"sources"' in text):
                sources = re.findall(r'"sources"\s*:\s*\[\s*"([^"]+)"', text)
                out.append(
                    self.finding(
                        title="JavaScript source map publicly accessible",
                        status=Status.LOW,
                        affected_url=url,
                        observed="Source map JSON confirmed in the first 1 KB"
                        + (f"\nFirst source: {sources[0]}" if sources else ""),
                        why_it_matters=(
                            "Source maps rebuild the original source, including comments, "
                            "internal routes and file structure."
                        ),
                        remediation="Do not deploy .map files, or restrict them to internal users.",
                        reproduce=[ctx.curl(url, "-s", "-r 0-1023")],
                    )
                )
        return out

    @staticmethod
    def _error_page_wanted(ctx: TargetContext, page: Page) -> bool:
        """Every stored response except scripts, static files and API documentation, whose
        examples can hold stack traces. An API path that answers with an error is read."""
        if page.status is None or "static" in page.tags:
            return False
        if page.source == "js" or page.content_type.endswith("javascript"):
            return False
        if "api_docs" not in page.tags or page.source == "url_list":
            return True
        return page.status >= 400 and not page.content_type.endswith("json")  # else APIGoblin
