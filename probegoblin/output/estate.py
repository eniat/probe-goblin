"""Several targets as one assessment: each finding once with the targets it affects."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from probegoblin.core.models import ORDER, SEVERITIES, Finding, Status, Table, TargetResult

# Matrix rows: findings to report plus observations. Manual checks and not assessed are counted.
MATRIX = (*SEVERITIES, Status.OBSERVATION)
SHORT = {
    Status.CRITICAL: "CRIT",
    Status.HIGH: "HIGH",
    Status.MEDIUM: "MED",
    Status.LOW: "LOW",
    Status.INFO: "INFO",
    Status.OBSERVATION: "OBS",
    Status.MANUAL_CHECK: "MAN",
    Status.OK: "OK",
    Status.NOT_ASSESSED: "N/A",
}
# Facts that show two targets share a box; tech and WAF alone do not.
INFRA_FACTS = ("IP", "TLS")
TECH_SHOWN = 8


def scanned(results: list[TargetResult]) -> list[int]:
    return [i for i, r in enumerate(results) if not r.skipped_reason]


def is_estate(results: list[TargetResult]) -> bool:
    return len(scanned(results)) >= 2


def labels(results: list[TargetResult]) -> list[str]:
    """Short name per target: the host, or host plus port and path where hosts repeat."""
    hosts = [r.host for r in results]
    out = []
    for result in results:
        if hosts.count(result.host) == 1:
            out.append(result.host)
            continue
        parts = urlsplit(result.target)
        out.append((parts.netloc + parts.path).rstrip("/") or result.target)
    return out


@dataclass
class Group:
    """One finding title from one module, on every target that has it."""

    module: str
    title: str
    finding_id: str = ""
    instances: list[tuple[int, Finding]] = field(default_factory=list)

    @property
    def status(self) -> Status:
        return min((f.status for _, f in self.instances), key=ORDER.index)

    @property
    def targets(self) -> list[int]:
        return sorted({index for index, _ in self.instances})

    def status_on(self, target: int) -> Status | None:
        found = [f.status for i, f in self.instances if i == target]
        return min(found, key=ORDER.index) if found else None


def group_findings(results: list[TargetResult]) -> list[Group]:
    """Findings grouped by module and title, worst first, then most widespread."""
    groups: dict[tuple[str, str], Group] = {}
    for index, result in enumerate(results):
        if result.skipped_reason:
            continue
        for module in result.modules:
            for finding in module.findings:
                if finding.status == Status.NOT_ASSESSED:
                    continue
                key = (module.module, finding.title)
                if key not in groups:
                    groups[key] = Group(module=module.module, title=finding.title)
                groups[key].instances.append((index, finding))
    seen = list(groups.values())
    return sorted(
        seen,
        key=lambda g: (ORDER.index(g.status), -len(g.targets), seen.index(g)),
    )


def _prefix(group: Group) -> str:
    for _, finding in group.instances:
        if "-" in finding.finding_id:
            return finding.finding_id.rsplit("-", 1)[0]
    return group.module[:3].upper()


def renumber(groups: list[Group]) -> None:
    """One ID per finding across the run, so HDR-001 means the same thing on every target."""
    numbers: dict[str, int] = {}
    for group in groups:
        prefix = _prefix(group)
        numbers[prefix] = numbers.get(prefix, 0) + 1
        group.finding_id = f"{prefix}-{numbers[prefix]:03d}"
        for _, finding in group.instances:
            finding.finding_id = group.finding_id


# Fields a finding shows under its target when they differ, or once for all when they match.
FIELDS = (
    ("Observed", "observed"),
    ("Expected", "expected"),
    ("Why", "why_it_matters"),
    ("Fix", "remediation"),
    ("Reproduce", "reproduce"),
    ("Manual", "manual_steps"),
    ("Ref", "references"),
    ("Markdown", "markdown"),
)


# Shared fields shown above the list of targets; the rest go below it.
ABOVE = ("observed", "expected")


def split_fields(group: Group) -> tuple[list[str], list[str]]:
    """Attribute names that match on every instance, and those that differ.

    One instance keeps everything under its target, so it reads like a normal finding.
    """
    if len(group.instances) == 1:
        return [], [attr for _, attr in FIELDS]
    same: list[str] = []
    differ: list[str] = []
    for _, attr in FIELDS:
        values = [getattr(f, attr) for _, f in group.instances]
        (same if all(v == values[0] for v in values) else differ).append(attr)
    return same, differ


def identical(group: Group) -> bool:
    """Several targets with exactly the same observation."""
    observed = [f.observed for _, f in group.instances]
    return len(group.targets) > 1 and all(o == observed[0] for o in observed)


# Shared infrastructure


@dataclass
class Shared:
    """Facts and tables that are the same on several targets."""

    targets: list[int]
    facts: list[tuple[str, str]] = field(default_factory=list)
    tables: list[tuple[str, Table]] = field(default_factory=list)


def _facts(result: TargetResult) -> list[tuple[str, str]]:
    facts = []
    if result.ips:
        facts.append(
            ("IP", ", ".join(sorted(result.ips)) + (f" ({result.cdn})" if result.cdn else ""))
        )
    if result.tls_summary:
        facts.append(("TLS", result.tls_summary))
    if result.waf_summary:
        facts.append(("WAF", result.waf_summary))
    if result.tech_summary:
        tech = ", ".join(result.tech_summary[:TECH_SHOWN])
        if len(result.tech_summary) > TECH_SHOWN:
            tech += f" (+{len(result.tech_summary) - TECH_SHOWN} more)"
        facts.append(("Tech", tech))
    return facts


def table_key(module: str, table: Table) -> tuple:
    return (
        module,
        table.title,
        tuple(table.columns),
        tuple(tuple(row) for row in table.rows),
        table.caption,
    )


def shared_infrastructure(results: list[TargetResult]) -> list[Shared]:
    """Targets that share an IP, a TLS result or a whole table, grouped by who shares it."""
    facts: dict[tuple[str, str], set[int]] = {}
    tables: dict[tuple, tuple[str, Table, set[int]]] = {}
    for index in scanned(results):
        result = results[index]
        for fact in _facts(result):
            facts.setdefault(fact, set()).add(index)
        for module in result.modules:
            for table in module.tables:
                key = table_key(module.module, table)
                tables.setdefault(key, (module.module, table, set()))[2].add(index)
    by_targets: dict[frozenset[int], Shared] = {}

    def entry(targets: set[int]) -> Shared:
        sharers = frozenset(targets)
        if sharers not in by_targets:
            by_targets[sharers] = Shared(targets=sorted(targets))
        return by_targets[sharers]

    for (name, value), targets in facts.items():
        if len(targets) > 1 and name in INFRA_FACTS:
            entry(targets).facts.append((name, value))
    for module_name, table, targets in tables.values():
        if len(targets) > 1:
            entry(targets).tables.append((module_name, table))
    # Tech and WAF only join a group already shared for an infrastructure reason.
    for (name, value), targets in facts.items():
        sharers = frozenset(targets)
        if len(targets) > 1 and name not in INFRA_FACTS and sharers in by_targets:
            by_targets[sharers].facts.append((name, value))
    order = ("IP", "TLS", "WAF", "Tech")
    for shared in by_targets.values():
        shared.facts.sort(key=lambda fact: order.index(fact[0]))
    return sorted(by_targets.values(), key=lambda s: (-len(s.targets), s.targets))


def shared_tables(shared: list[Shared]) -> dict[tuple, list[int]]:
    """Table key to the targets it is shown once for."""
    return {table_key(m, t): s.targets for s in shared for m, t in s.tables}


def prepare(results: list[TargetResult]) -> tuple[list[Group], list[Shared]]:
    """Groups with run-wide IDs (set on the findings too) and shared infrastructure."""
    groups = group_findings(results)
    renumber(groups)
    return groups, shared_infrastructure(results)
