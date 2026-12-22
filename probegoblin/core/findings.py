"""Helpers modules share for building findings."""

from __future__ import annotations

from probegoblin.core.models import ORDER, SEVERITIES, Finding, worst

MAX_LISTED = 5
MAX_SEEN = 10  # different results listed in one finding before 'and N more'


def merge_across_pages(findings: list[Finding]) -> list[Finding]:
    """Collapse findings that are identical apart from the page into one, listing the pages."""
    groups: dict[tuple, list[Finding]] = {}
    for finding in findings:
        key = (finding.title, finding.status, finding.observed, finding.expected)
        groups.setdefault(key, []).append(finding)
    merged: list[Finding] = []
    for group in groups.values():
        first = group[0]
        others = []
        for finding in group[1:]:
            if finding.affected_url != first.affected_url and finding.affected_url not in others:
                others.append(finding.affected_url)
        if others:
            first = first.model_copy(deep=True)
            shown = ", ".join(others[:MAX_LISTED])
            if len(others) > MAX_LISTED:
                shown += f" and {len(others) - MAX_LISTED} more"
            first.observed = f"{first.observed or ''}\nAlso on: {shown}".strip()
        merged.append(first)
    return merged


def one_per_site(findings: list[Finding]) -> list[Finding]:
    """One finding per title. What was seen is listed once with the pages it was seen on, and
    what differs between pages is a line each."""
    titles: dict[str, list[Finding]] = {}
    for finding in merge_across_pages(findings):
        titles.setdefault(finding.title, []).append(finding)
    out: list[Finding] = []
    for group in titles.values():
        first = min(group, key=lambda f: ORDER.index(f.status))
        if len(group) == 1:
            out.append(first)
            continue
        lines = [f"{f.affected_url}: {f.observed}" for f in group[:MAX_SEEN]]
        if len(group) > MAX_SEEN:
            lines.append(f"and {len(group) - MAX_SEEN} more")
        fixes = list(dict.fromkeys(f.remediation for f in group if f.remediation))
        out.append(
            first.model_copy(
                update={
                    "observed": "\n".join(lines),
                    "why_it_matters": "\n".join(dict.fromkeys(f.why_it_matters for f in group)),
                    "remediation": "\n".join(fixes) or None,
                    "manual_steps": list(dict.fromkeys(s for f in group for s in f.manual_steps)),
                }
            )
        )
    return out


def combine(findings: list[Finding], title: str, common: str = "") -> list[Finding]:
    """Fold two or more problems on one page into a single finding at the worst level.

    Each problem keeps its level, title, detail, reason and fix as a numbered line. common is
    text every problem's Observed repeats (the policy or header value), shown once at the end."""
    problems = sorted(
        (f for f in findings if f.status in SEVERITIES), key=lambda f: ORDER.index(f.status)
    )
    if len(problems) < 2:
        return findings
    lines: list[str] = []
    whys: list[str] = []
    fixes: list[str] = []
    for number, finding in enumerate(problems, start=1):
        detail = finding.observed or ""
        if common:
            detail = detail.replace(common, "").strip(" ()\n")
        lines.append(
            f"{number}. {finding.status.name} {finding.title}" + (f": {detail}" if detail else "")
        )
        whys.append(f"{number}. {finding.why_it_matters}")
        if finding.remediation:
            fixes.append(f"{number}. {finding.remediation}")
    merged = problems[0].model_copy(
        update={
            "title": title,
            "status": worst([f.status for f in problems]),
            "observed": "\n".join(lines) + (f"\n{common}" if common else ""),
            "expected": None,
            "why_it_matters": "\n".join(whys),
            "remediation": "\n".join(fixes) or None,
            "reproduce": list(dict.fromkeys(c for f in problems for c in f.reproduce)),
            "references": list(dict.fromkeys(r for f in problems for r in f.references)),
        }
    )
    kept = [f for f in findings if all(f is not problem for problem in problems)]
    return [merged, *kept]
