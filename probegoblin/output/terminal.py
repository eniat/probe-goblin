"""Terminal output with rich. The same output, ANSI stripped, is what --save writes."""

from __future__ import annotations

import re

from rich.console import Console, ConsoleOptions, RenderResult
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.segment import Segment
from rich.table import Table as RichTable
from rich.text import Text

from probegoblin import TAGLINE, __version__
from probegoblin.core.models import ORDER, Finding, ModuleResult, Status, Table, TargetResult
from probegoblin.core.preflight import TargetPlan
from probegoblin.core.registry import Goblin
from probegoblin.output import art, estate
from probegoblin.output.estate import Group, Shared

TITLE_SHADES = [
    "#b6f07a",
    "#9be564",
    "#86d856",
    "#6fc947",
    "#5ab83a",
    "#47a52f",
    "#389326",
    "#2c821e",
]
# Goblin colours from light at the top to darker at the feet, spread over however many rows.
GOBLIN_PALETTE = ["#a8ec6c", "#93e05c", "#7fd24f", "#6cc544", "#5ab83a", "#4aa82f"]
GOBLIN_SHADES = [
    GOBLIN_PALETTE[row * len(GOBLIN_PALETTE) // len(art.GOBLIN)] for row in range(len(art.GOBLIN))
]
STAFF = "#ffa516"  # the same orange as the other goblins' props

STATUS_STYLE = {
    Status.CRITICAL: ("CRITICAL", "bold white on dark_red"),
    Status.HIGH: ("HIGH", "bold white on red3"),
    Status.MEDIUM: ("MEDIUM", "bold black on dark_orange"),
    Status.LOW: ("LOW", "bold black on yellow3"),
    Status.INFO: ("INFO", "bold white on dodger_blue3"),
    Status.MANUAL_CHECK: ("MANUAL CHECK", "bold black on gold1"),
    Status.OBSERVATION: ("OBSERVATION", "bold black on grey70"),
    Status.OK: ("OK", "bold white on green4"),
    Status.NOT_ASSESSED: ("NOT ASSESSED", "bold white on grey42"),
}
PLURAL = {
    Status.CRITICAL: ("critical", "critical"),
    Status.HIGH: ("high", "high"),
    Status.MEDIUM: ("medium", "medium"),
    Status.LOW: ("low", "low"),
    Status.INFO: ("info", "info"),
    Status.MANUAL_CHECK: ("manual check", "manual checks"),
    Status.OBSERVATION: ("observation", "observations"),
    Status.OK: ("ok", "ok"),
    Status.NOT_ASSESSED: ("not assessed", "not assessed"),
}
# Header grade colours, by letter: green for A, yellow to red below.
GRADE_STYLE = {
    "A": "bold green3",
    "B": "bold yellow3",
    "C": "bold dark_orange",
    "D": "bold red3",
    "F": "bold dark_red",
}
ALL_FIELDS = ("affected_url", *(attr for _, attr in estate.FIELDS))
LINK = re.compile(r"https?://\S+")
LABEL_WIDTH = 14  # a finding's label column with its padding
STAND_IN = 0xE000  # private use characters, never in a finding
COUNT_STYLE = {
    Status.CRITICAL: "bold dark_red",
    Status.HIGH: "bold red3",
    Status.MEDIUM: "bold dark_orange",
    Status.LOW: "bold yellow3",
    Status.INFO: "bold dodger_blue1",
    Status.MANUAL_CHECK: "bold gold1",
    Status.OBSERVATION: "bold grey70",
    Status.OK: "bold green",
    Status.NOT_ASSESSED: "grey50",
}


def counts_text(counts: dict[Status, int], include_zero: bool = False) -> Text:
    text = Text()
    parts = [
        (status, counts.get(status, 0)) for status in ORDER if include_zero or counts.get(status, 0)
    ]
    for index, (status, number) in enumerate(parts):
        if index:
            text.append(" | ", style="grey50")
        word = PLURAL[status][0 if number == 1 else 1]
        text.append(f"{number} {word}", style=COUNT_STYLE[status] if number else "grey50")
    return text


class _WholeLinks:
    """Prints a layout with its stand-in characters replaced by the links they stand for."""

    def __init__(self, layout: Padding, links: dict[str, str]) -> None:
        self.layout = layout
        self.links = links

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        for line in console.render_lines(self.layout, options):
            for index, segment in enumerate(line):
                mark = next((m for m in self.links if m in segment.text), None)
                if mark:
                    link = segment.text.split(mark)[0] + self.links[mark]
                    line = [*line[:index], Segment(link, segment.style)]
                    break
            yield from line
            yield Segment.line()


class Renderer:
    def __init__(self, console: Console, verbose: bool = False, secrets: list[str] | None = None):
        self.console = console
        self.verbose = verbose
        self.secrets = [s for s in (secrets or []) if s]

    def mask(self, value: str | None) -> str:
        text = value or ""
        for secret in self.secrets:
            text = text.replace(secret, "<masked>")
        return text

    # Banner and pre-flight

    @staticmethod
    def _goblin_row(row: int) -> Text:
        line = Text()
        for col, char in enumerate(art.GOBLIN[row]):
            colour = STAFF if art.is_staff(row, col) else GOBLIN_SHADES[row]
            line.append(char, style=colour)
        line.append(" " * (art.GOBLIN_WIDTH - len(art.GOBLIN[row])))
        return line

    def banner(self) -> None:
        """Goblin poking the title with its staff. Feet sit on the title's bottom line.

        Wide terminals get the title on one line, narrower ones "Probe" over "Goblin",
        then the goblin alone, then just the tagline."""
        tag = Text()
        tag.append(f"ProbeGoblin {__version__}", style="bold green3")
        tag.append(" | ", style="grey50")
        tag.append(TAGLINE, style="italic grey70")
        width = self.console.width
        wide = art.GOBLIN_WIDTH + max(len(line) for line in art.TITLE_WIDE)
        stacked_title = art.TITLE_PROBE + art.TITLE_GOBLIN
        stacked = art.GOBLIN_WIDTH + max(len(line) for line in stacked_title)
        if width >= wide:
            title = art.TITLE_WIDE
        elif width >= stacked:
            title = stacked_title
        else:
            title = []
        if width >= art.GOBLIN_WIDTH:
            first = len(art.GOBLIN) - len(title)
            for row in range(len(art.GOBLIN)):
                line = self._goblin_row(row)
                index = row - first
                if 0 <= index < len(title):
                    shade = TITLE_SHADES[index % len(TITLE_SHADES)]
                    line.append(title[index], style=f"bold {shade}")
                self.console.print(line, no_wrap=True, crop=True)
            self.console.print()
            # Under the title when the tagline fits there, otherwise from the left edge.
            fits = art.GOBLIN_WIDTH + len(tag) <= width
            pad = " " * art.GOBLIN_WIDTH if title and fits else ""
            self.console.print(Text.assemble(pad, tag), no_wrap=True, crop=True)
        else:
            self.console.print(tag)
        self.console.print()

    def preflight(
        self,
        plans: list[TargetPlan],
        run: list[Goblin],
        skipped: list[tuple[Goblin, str]],
        requests: int,
        cap: int,
        browser_loads: int,
        browser_note: str | None,
        extras: list[tuple[str, str]] | None = None,
    ) -> None:
        grid = RichTable.grid(padding=(0, 2))
        grid.add_column(style="bold green3", no_wrap=True)
        grid.add_column()
        for plan in plans:
            if plan.error:
                grid.add_row(
                    "Target", Text(f"{plan.raw}  ", style="bold") + Text(plan.error, "red")
                )
                continue
            grid.add_row("Target", Text(plan.url, style="bold"))
            ips = ", ".join(plan.ips) + (f" ({plan.cdn})" if plan.cdn else "")
            grid.add_row("Resolved" if not plan.pinned_ip else "Pinned", ips)
            if plan.note:
                grid.add_row("", Text(plan.note, style="gold1"))
        grid.add_row("Modules", ", ".join(g.name for g in run) or "none")
        for goblin, reason in skipped:
            grid.add_row("Skipped", Text(f"{goblin.name}: {reason}", style="grey62"))
        sent = f"up to {min(requests, cap)} Python requests per target (cap {cap})"
        grid.add_row("Requests", sent)
        if requests > cap:
            grid.add_row(
                "",
                Text(
                    f"The selected checks can need {requests}. Checks past the cap show as not "
                    f"assessed; --max-requests {requests} fits them all.",
                    style="gold1",
                ),
            )
        if browser_note == "up to":
            loads = f"up to {browser_loads} page loads per target"
        else:
            loads = f"none ({browser_note})" if browser_note else "none"
        grid.add_row("Browser", loads)
        for label, value in extras or []:
            grid.add_row(label, value)
        self.console.print(
            Panel(grid, title="[bold]Pre-flight[/]", border_style="green4", expand=False)
        )

    # Results

    def target(self, result: TargetResult) -> None:
        self.console.print()
        if result.skipped_reason:
            self.console.print(
                Panel(
                    Text(f"{result.target}\n{result.skipped_reason}"),
                    title="[bold]Skipped[/]",
                    border_style="red3",
                )
            )
            return
        self.console.print(self._summary_panel(result))
        for module in result.modules:
            self._module(module)
        self._footer(result)

    def _summary_panel(self, result: TargetResult) -> Panel:
        grid = RichTable.grid(padding=(0, 2))
        grid.add_column(style="bold green3", no_wrap=True)
        grid.add_column()
        grid.add_row("Target", Text(result.target, style="bold"))
        ips = ", ".join(result.ips) + (f" ({result.cdn})" if result.cdn else "")
        grid.add_row("Pinned" if result.pinned_ip else "Resolved", ips or "-")
        ran = {m.module for m in result.modules if not m.not_assessed_reason}
        if "TechnologyGoblin" in ran:
            tech = ", ".join(result.tech_summary[:8]) or "nothing identified"
            if len(result.tech_summary) > 8:
                tech += f" (+{len(result.tech_summary) - 8} more)"
            if result.favicon_hash is not None:
                tech += f" | favicon mmh3 {result.favicon_hash}"
            grid.add_row("Tech", self.mask(tech))
        else:
            grid.add_row("Tech", Text("not assessed in this run", "grey50"))
        grid.add_row("WAF", result.waf_summary or Text("not assessed in this run", "grey50"))
        grid.add_row("TLS", result.tls_summary or Text("not assessed in this run", "grey50"))
        if result.grade:
            grid.add_row("Grade", Text(result.grade, style=GRADE_STYLE.get(result.grade[0], "")))
        minutes, seconds = divmod(int(result.duration), 60)
        grid.add_row(
            "Requests",
            f"{result.requests_sent} sent | {result.pages_browsed} pages browsed | "
            f"{result.blocked} blocked | {minutes}m {seconds:02d}s",
        )
        counts = self._counts(result.modules)
        grid.add_row("Results", counts_text(counts, include_zero=True))
        title = f"[bold]{result.host}[/]"
        if result.interrupted:
            title += " [bold red](interrupted)[/]"
        return Panel(grid, title=title, border_style="green4")

    @staticmethod
    def _counts(modules: list[ModuleResult]) -> dict[Status, int]:
        counts: dict[Status, int] = {}
        for module in modules:
            for finding in module.findings:
                counts[finding.status] = counts.get(finding.status, 0) + 1
            if module.not_assessed_reason and not module.findings:
                counts[Status.NOT_ASSESSED] = counts.get(Status.NOT_ASSESSED, 0) + 1
        return counts

    def _module(self, module: ModuleResult) -> None:
        counts = self._counts([module])
        header = Text(module.module, style="bold green3")
        header.append("   ")
        header.append_text(counts_text(counts))
        self.console.print()
        self.console.print(Rule(header, align="left", style="green4"))
        if module.not_assessed_reason:
            self.console.print(
                Padding(
                    Text(f"Not assessed: {self.mask(module.not_assessed_reason)}", "grey62"),
                    (0, 0, 0, 2),
                )
            )
        for table in module.tables:
            self._table(table)
        ordered = sorted(module.findings, key=lambda f: ORDER.index(f.status))
        for finding in ordered:
            if finding.status == Status.OK and not self.verbose:
                continue
            self._finding(finding)
        oks = counts.get(Status.OK, 0)
        if oks and not self.verbose:
            self.console.print(
                Padding(Text(f"{oks} ok (use --verbose to list)", "green"), (1, 0, 0, 2))
            )

    def _table(self, table: Table) -> None:
        rich_table = RichTable(
            title=table.title,
            title_style="bold",
            title_justify="left",
            header_style="bold green3",
            border_style="grey42",
            show_lines=False,
            caption=table.caption,
            caption_style="grey50",
            caption_justify="left",
        )
        for column in table.columns:
            rich_table.add_column(column, overflow="fold")
        for index, row in enumerate(table.rows):
            styles = table.styles[index] if index < len(table.styles) else []
            cells = [
                Text(self.mask(cell), style=styles[col] if col < len(styles) else "")
                for col, cell in enumerate(row)
            ]
            last = index + 1 == len(table.rows)
            if table.grouped and row:
                if index and table.rows[index - 1][0] == row[0]:
                    cells[0] = Text("")
                last = last or table.rows[index + 1][0] != row[0]
            rich_table.add_row(*cells, end_section=table.grouped and last)
        self.console.print(Padding(rich_table, (1, 0, 0, 2)))

    def _finding(self, finding: Finding) -> None:
        label, style = STATUS_STYLE[finding.status]
        head = Text()
        head.append(f" {label} ", style=style)
        if finding.finding_id:
            head.append(f"  {finding.finding_id}", style="bold")
        head.append(f"  {self.mask(finding.title)}", style="bold")
        self.console.print()
        self.console.print(Padding(head, (0, 0, 0, 2)))
        self._details(finding, ALL_FIELDS, 4)

    def _details(self, finding: Finding, attrs: list[str] | tuple[str, ...], indent: int) -> None:
        """Print a finding's rows. A link in Fix too long for its column gets a line of its own
        and runs past the edge, so it stays whole in the terminal and in --save."""
        room = self.console.width - indent - LABEL_WIDTH
        links: dict[str, str] = {}

        def stand_in(match: re.Match) -> str:
            if len(match[0]) <= room:
                return match[0]
            mark = chr(STAND_IN + len(links))
            links[mark] = match[0]
            return f"\n{mark}"

        fix = self.mask(finding.remediation) if finding.remediation else ""
        marked = LINK.sub(stand_in, fix)
        if links:
            finding = finding.model_copy(update={"remediation": marked})
        grid = self._grid(finding, attrs)
        if grid.row_count:
            shown = Padding(grid, (0, 0, 0, indent))
            self.console.print(_WholeLinks(shown, links) if links else shown, crop=not links)

    def _grid(self, finding: Finding, attrs: list[str] | tuple[str, ...]) -> RichTable:
        """The labelled detail rows of a finding, limited to the attributes given."""
        grid = RichTable.grid(padding=(0, 2))
        grid.add_column(style="grey62", no_wrap=True, min_width=10)
        grid.add_column(overflow="fold")
        if "affected_url" in attrs:
            grid.add_row("URL", self.mask(finding.affected_url))
        if "observed" in attrs and finding.observed:
            grid.add_row("Observed", self.mask(finding.observed))
        if "expected" in attrs and finding.expected:
            grid.add_row("Expected", self.mask(finding.expected))
        if "why_it_matters" in attrs and finding.status != Status.OK:
            grid.add_row("Why", self.mask(finding.why_it_matters))
        if "remediation" in attrs and finding.remediation:
            grid.add_row("Fix", self.mask(finding.remediation))
        if "reproduce" in attrs:
            for index, command in enumerate(finding.reproduce):
                label = "Reproduce" if index == 0 else ""
                grid.add_row(label, Text(self.mask(command), style="cyan"))
        if "manual_steps" in attrs:
            for index, step in enumerate(finding.manual_steps):
                grid.add_row("Manual" if index == 0 else "", f"{index + 1}. {self.mask(step)}")
        if "references" in attrs:
            for index, ref in enumerate(finding.references):
                grid.add_row("Ref" if index == 0 else "", Text(ref, style="grey62"))
        return grid

    def _footer(self, result: TargetResult) -> None:
        self.console.print()
        counts = self._counts(result.modules)
        summary = Text("Summary    ", style="bold green3")
        summary.append_text(counts_text(counts, include_zero=True))
        self.console.print(summary)
        self._not_assessed(result)

    def _not_assessed(self, result: TargetResult) -> None:
        missing: list[tuple[str, str]] = []
        for module in result.modules:
            if module.not_assessed_reason:
                missing.append((module.module, module.not_assessed_reason))
            for finding in module.findings:
                if finding.status == Status.NOT_ASSESSED:
                    reason = (finding.observed or "").removeprefix("Not assessed: ")
                    missing.append((module.module, f"{finding.title}: {reason}"))
        if missing:
            self.console.print(Text("Not assessed", style="bold grey70"))
            width = max(len(name) for name, _ in missing)
            for name, reason in missing:
                line = Text(f"  {name.ljust(width)}   ", style="grey70")
                line.append(self.mask(reason), style="grey62")
                self.console.print(line)
        if result.skipped_urls:
            self.console.print(Text("Not requested (look like actions such as logout)", "bold"))
            for url in result.skipped_urls:
                self.console.print(Text(f"  {self.mask(url)}", style="grey62"))

    # Results

    def report(self, results: list[TargetResult]) -> None:
        """Per target for one target, as one assessment for several."""
        if not estate.is_estate(results):
            for result in results:
                self.target(result)
            self.combined(results)
            return
        groups, shared = estate.prepare(results)
        names = estate.labels(results)
        self._matrix(results, groups, names)
        self._grouped(results, groups, names)
        self._shared(shared, names)
        self._targets(results, shared, names)

    def _section(self, title: str) -> None:
        self.console.print()
        self.console.print(Rule(Text(title, style="bold green3"), align="left", style="green4"))

    def _matrix(self, results: list[TargetResult], groups: list[Group], names: list[str]) -> None:
        columns = estate.scanned(results)
        rows = [g for g in groups if g.status in estate.MATRIX]
        width = sum(max(len(names[i]), 6) + 3 for i in columns) + 50
        keyed = width > self.console.width
        self._section("Overview")
        if keyed:
            for number, index in enumerate(columns, start=1):
                line = Text(f"  {number:>2}  ", style="bold green3")
                line.append(names[index])
                self.console.print(line)
        table = RichTable(header_style="bold green3", border_style="grey42")
        table.add_column("ID", style="grey62", no_wrap=True)
        table.add_column("Finding", overflow="fold", min_width=24)
        for number, index in enumerate(columns, start=1):
            table.add_column(str(number) if keyed else names[index], justify="center")
        for position, group in enumerate(rows):
            cells = []
            for index in columns:
                status = group.status_on(index)
                if status is None or status == Status.OK:
                    cells.append(Text("·", style="grey42"))
                else:
                    # Style only the label, so centring pads with plain space between rows.
                    cell = Text()
                    cell.append(f" {estate.SHORT[status]} ", style=STATUS_STYLE[status][1])
                    cells.append(cell)
            table.add_row(
                group.finding_id,
                self.mask(group.title),
                *cells,
                end_section=position == len(rows) - 1,
            )
        if not rows:
            table.add_row("", Text("nothing to report", style="green"), *("" for _ in columns))
        counted = [self._counts(results[i].modules) for i in columns]
        for label, status in (
            ("Manual checks", Status.MANUAL_CHECK),
            ("Not assessed", Status.NOT_ASSESSED),
        ):
            table.add_row(
                "",
                Text(label, style="grey62"),
                *(Text(str(c.get(status, 0)), style="grey62") for c in counted),
            )
        table.add_row(
            "",
            Text("Requests sent", style="grey62"),
            *(Text(str(results[i].requests_sent), style="grey62") for i in columns),
        )
        if any(results[i].grade for i in columns):
            table.add_row(
                "",
                Text("Header grade", style="grey62"),
                *(
                    Text(
                        (results[i].grade or "-").split(" ")[0],
                        style=GRADE_STYLE.get((results[i].grade or " ")[0], "grey62"),
                    )
                    for i in columns
                ),
            )
        self.console.print(Padding(table, (1, 0, 0, 2)))
        for index, result in enumerate(results):
            if result.skipped_reason:
                line = Text(f"  Skipped  {names[index]}: ", style="bold red3")
                line.append(self.mask(result.skipped_reason), style="grey62")
                self.console.print(line)

    def _grouped(self, results: list[TargetResult], groups: list[Group], names: list[str]) -> None:
        total = len(estate.scanned(results))
        self._section(f"Findings across {total} targets")
        hidden = 0
        for group in groups:
            shown = group
            if not self.verbose:
                kept = [(i, f) for i, f in group.instances if f.status != Status.OK]
                hidden += len(group.instances) - len(kept)
                if not kept:
                    continue
                shown = Group(group.module, group.title, group.finding_id, kept)
            self._group(shown, names, total)
        if hidden:
            self.console.print(
                Padding(Text(f"{hidden} ok (use --verbose to list)", "green"), (1, 0, 0, 2))
            )

    def _group(self, group: Group, names: list[str], total: int) -> None:
        label, style = STATUS_STYLE[group.status]
        head = Text()
        head.append(f" {label} ", style=style)
        head.append(f"  {group.finding_id}", style="bold")
        head.append(f"  {self.mask(group.title)}", style="bold")
        spread = f"   {len(group.targets)} of {total} targets"
        if estate.identical(group):
            spread += ", same result"
        head.append(spread, style="grey62")
        same, differ = estate.split_fields(group)
        first = group.instances[0][1]
        self.console.print()
        self.console.print(Padding(head, (0, 0, 0, 2)))
        # What every target shows goes above the list; how to read and fix it goes below.
        self._details(first, [a for a in same if a in estate.ABOVE], 4)
        for index, finding in group.instances:
            name = Text(names[index], style="bold green3")
            if finding.status != group.status:
                own, own_style = STATUS_STYLE[finding.status]
                name.append("  ")
                name.append(f" {own} ", style=own_style)
            self.console.print(Padding(name, (0, 0, 0, 4)))
            self._details(finding, ["affected_url", *differ], 6)
        self._details(first, [a for a in same if a not in estate.ABOVE], 4)

    def _shared(self, shared: list[Shared], names: list[str]) -> None:
        if not shared:
            return
        self._section("Shared infrastructure")
        for item in shared:
            grid = RichTable.grid(padding=(0, 2))
            grid.add_column(style="bold green3", no_wrap=True)
            grid.add_column(overflow="fold")
            grid.add_row("Targets", ", ".join(names[i] for i in item.targets))
            for name, value in item.facts:
                grid.add_row(name, self.mask(value))
            if item.tables:
                titles = ", ".join(table.title for _, table in item.tables)
                grid.add_row("Tables", f"{titles} (shown once below)")
            title = f"[bold]Shared by {len(item.targets)} targets[/]"
            self.console.print()
            self.console.print(
                Padding(Panel(grid, title=title, border_style="green4", expand=False), (0, 0, 0, 2))
            )
            for _, table in item.tables:
                self._table(table)

    def _targets(self, results: list[TargetResult], shared: list[Shared], names: list[str]) -> None:
        once = estate.shared_tables(shared)
        self._section("Targets")
        for index, result in enumerate(results):
            if result.skipped_reason:
                continue
            self.console.print()
            self.console.print(self._summary_panel(result))
            for module in result.modules:
                for table in module.tables:
                    others = once.get(estate.table_key(module.module, table))
                    if others is None:
                        self._table(table)
                        continue
                    line = Text(f"  {table.title}: ", style="grey70")
                    line.append("same on " + ", ".join(names[i] for i in others if i != index))
                    line.append(", shown under Shared infrastructure", style="grey62")
                    self.console.print(line)
            self._not_assessed(result)

    def sign_off(self, results: list[TargetResult]) -> None:
        counts: dict[Status, int] = {}
        for result in results:
            for status, number in self._counts(result.modules).items():
                counts[status] = counts.get(status, 0) + number
        scanned = sum(1 for r in results if not r.skipped_reason)
        interrupted = any(r.interrupted for r in results)
        lines = [
            Text(f"{scanned} target{'s' if scanned != 1 else ''} poked", style="bold green3"),
            counts_text({k: v for k, v in counts.items() if k != Status.OK}, include_zero=False)
            or Text("nothing to report", style="green"),
            Text(
                (
                    "Interrupted: results above are partial."
                    if interrupted
                    else "Evidence gathering is over to you."
                ),
                style="bold red" if interrupted else "italic grey70",
            ),
        ]
        self.console.print()
        for line in lines:
            self.console.print(line)

    def combined(self, results: list[TargetResult]) -> None:
        if len(results) < 2:
            return
        table = RichTable(
            title="All targets",
            title_style="bold green3",
            title_justify="left",
            header_style="bold green3",
            border_style="grey42",
        )
        shown = [status for status in ORDER if status != Status.OK]
        table.add_column("Target")
        for status in shown:
            table.add_column(STATUS_STYLE[status][0].title())
        table.add_column("Sent")
        for result in results:
            if result.skipped_reason:
                table.add_row(result.target, *("-" for _ in shown), Text("skipped", "red"))
                continue
            counts = self._counts(result.modules)
            table.add_row(
                result.target,
                *(str(counts.get(status, 0)) for status in shown),
                str(result.requests_sent),
            )
        self.console.print()
        self.console.print(table)
