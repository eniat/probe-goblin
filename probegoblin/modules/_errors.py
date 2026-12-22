"""Rules for error pages, stack traces and directory listings, shared by the Goblins that read
responses."""

from __future__ import annotations

import re

from probegoblin.core.context import TargetContext
from probegoblin.core.findings import MAX_LISTED
from probegoblin.core.models import Finding, Page, Status
from probegoblin.core.registry import Goblin
from probegoblin.core.secrets import redact_text

ERROR_SIGNS: list[tuple[str, re.Pattern, Status, str]] = [
    (
        "Directory listing enabled",
        # Apache and nginx, Python's http.server, and Express's serve-index
        re.compile(
            r"<title>\s*Index of /|<h1>Directory listing for /|<title>\s*listing directory /",
            re.I,
        ),
        Status.LOW,
        "Directory contents are listed, exposing file names.",
    ),
    (
        "Django debug page",
        re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>"),
        Status.MEDIUM,
        "Debug mode shows settings, paths and source code.",
    ),
    (
        "Laravel or Whoops debug page",
        re.compile(r"Whoops, looks like something went wrong|ignition-|class=\"exception_title\""),
        Status.MEDIUM,
        "Debug error pages show source code, environment and stack traces.",
    ),
    (
        "ASP.NET detailed error page",
        re.compile(r"Server Error in '[^']*' Application|<b> Stack Trace: </b>"),
        Status.LOW,
        "Detailed errors show stack traces and source lines.",
    ),
    (
        "Java stack trace",
        re.compile(r"\bat [\w$.]+\([\w$]+\.java:\d+\)|Exception in thread \""),
        Status.LOW,
        "Stack traces reveal classes, libraries and internal structure.",
    ),
    (
        "Python traceback",
        re.compile(r"Traceback \(most recent call last\):"),
        Status.LOW,
        "Tracebacks reveal source paths and code.",
    ),
    (
        "PHP error output",
        re.compile(
            r"<b>(Fatal error|Warning|Parse error|Notice)</b>:.{0,200}? in <b>/|Stack trace:\s*#0",
            re.S,
        ),
        Status.LOW,
        "PHP errors reveal file paths and code structure.",
    ),
    (
        "Node.js stack trace",
        # Plain text, JSON (a written-out \n) and Express's HTML page, where each line is an
        # <li> or follows a <br>. The function name is optional.
        re.compile(
            r"(?:\n|\\n|<li>|<br\s*/?>)(?:\s|&nbsp;)*at (?:[\w.$<>&;\[\] ]{1,80} \()?"
            r"(?:file://)?(?:/|[A-Za-z]:\\)[^()<>\"'\n]{1,300}?\.(?:[cm]?js|ts):\d+:\d+"
        ),
        Status.LOW,
        "Stack traces reveal file paths and modules.",
    ),
    (
        "Rails error page",
        re.compile(r"Action Controller: Exception caught|ActionController::RoutingError"),
        Status.LOW,
        "Rails debug pages reveal routes and source.",
    ),
    (
        "Spring Whitelabel error page",
        re.compile(r"Whitelabel Error Page"),
        Status.INFO,
        "Identifies Spring Boot. No stack trace by itself.",
    ),
    (
        "Internal file path in response",
        re.compile(
            r"(/var/www/|/home/\w+/|/usr/local/\w+/|/opt/\w+/|[CD]:\\(?:inetpub|Users|Windows)\\)"
        ),
        Status.INFO,
        "Server file paths help an attacker map the system.",
    ),
    (
        "Default server page",
        re.compile(
            r"Welcome to nginx!|Apache2 (Ubuntu|Debian) Default Page|<h1>It works!</h1>|"
            r"<title>IIS Windows Server</title>|Test Page for the Apache HTTP Server",
        ),
        Status.INFO,
        "A default install page suggests an unconfigured or forgotten virtual host.",
    ),
]


def error_findings(
    goblin: Goblin, ctx: TargetContext, pages: list[Page], auth: bool = True
) -> list[Finding]:
    """One finding per rule each page matches. auth: whether the reproduce command carries the
    placeholders for --cookie and --header."""
    out: list[Finding] = []
    for page in pages:
        text = page.text
        for title, pattern, status, why in ERROR_SIGNS:
            match = pattern.search(text)
            if not match:
                continue
            start = max(0, match.start() - 60)
            snippet = redact_text(" ".join(text[start : match.end() + 80].split()))[:220]
            out.append(
                goblin.finding(
                    title=title,
                    status=status,
                    affected_url=page.url,
                    observed=f"Status {page.status}: ...{snippet}...",
                    why_it_matters=why,
                    remediation=(
                        "Turn off debug output and use generic error pages."
                        if status != Status.INFO
                        else None
                    ),
                    reproduce=[
                        ctx.curl(page.url, "-s", auth=auth) + f" | grep -c {_grep_word(title)}"
                    ],
                )
            )
    return out


def one_per_title(findings: list[Finding]) -> list[Finding]:
    """The same kind of error on several pages is one finding, listing the other pages. Their
    text differs by path, so merge_across_pages would keep one each."""
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(finding.title, []).append(finding)
    out = []
    for first, *rest in groups.values():
        others = list(dict.fromkeys(f.affected_url for f in rest))
        if others:
            shown = ", ".join(others[:MAX_LISTED])
            if len(others) > MAX_LISTED:
                shown += f" and {len(others) - MAX_LISTED} more"
            first.observed = f"{first.observed}\nAlso on: {shown}"
        out.append(first)
    return out


def _grep_word(title: str) -> str:
    words = {
        "Directory listing enabled": "-iE 'Index of|Directory listing for|listing directory'",
        "Django debug page": "'DEBUG = True'",
        "Laravel or Whoops debug page": "-iE 'whoops|ignition'",
        "ASP.NET detailed error page": "'Server Error in'",
        "Java stack trace": "-E '\\.java:[0-9]+\\)'",
        "Python traceback": "'Traceback'",
        "PHP error output": "-E 'Fatal error|Stack trace'",
        "Node.js stack trace": "-E '\\.[cm]?[jt]s:[0-9]+:[0-9]+'",
        "Rails error page": "'Action Controller'",
        "Spring Whitelabel error page": "'Whitelabel Error Page'",
        "Internal file path in response": "-E '/var/www/|/home/|inetpub'",
        "Default server page": "-iE 'welcome to nginx|default page|it works'",
    }
    return words.get(title, "''")
