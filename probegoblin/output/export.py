"""--json and --html: the same results as the terminal, as one file for the whole run."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime

from rich.style import Style
from rich.terminal_theme import TerminalTheme

from probegoblin import __version__
from probegoblin.core.config import Settings
from probegoblin.core.models import ORDER, Finding, ModuleResult, Status, Table, TargetResult
from probegoblin.output import estate, markdown
from probegoblin.output.estate import Group, Shared
from probegoblin.output.terminal import STATUS_STYLE

SCHEMA = 1


def _csp() -> str:
    """Defence in depth: the report shows text taken from the target, so even if escaping
    ever slipped, nothing but the report's own script could run. Styles stay inline (cells
    carry their terminal colours as style attributes)."""
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode("utf-8")).digest()).decode()
    return (
        f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'"
    )


Mask = Callable[[str | None], str]


def _masked(value, mask: Mask):
    """Every string in the structure, with supplied secrets masked as in the terminal."""
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, list):
        return [_masked(item, mask) for item in value]
    if isinstance(value, dict):
        return {key: _masked(item, mask) for key, item in value.items()}
    return value


def counts(modules: list[ModuleResult]) -> dict[Status, int]:
    out: dict[Status, int] = {}
    for module in modules:
        if module.not_assessed_reason:
            out[Status.NOT_ASSESSED] = out.get(Status.NOT_ASSESSED, 0) + 1
        for finding in module.findings:
            out[finding.status] = out.get(finding.status, 0) + 1
    return out


def _generated() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


# JSON


def to_json(results: list[TargetResult], settings: Settings, mask: Mask) -> str:
    targets = []
    for result in results:
        data = result.model_dump(mode="json")
        data["counts"] = {s.value: n for s, n in counts(result.modules).items()}
        targets.append(data)
    document = {
        "tool": "ProbeGoblin",
        "version": __version__,
        "schema": SCHEMA,
        "generated": _generated(),
        "levels": [s.value for s in ORDER],
        "login": settings.login,
        "proxy": settings.proxy,
        "targets": targets,
    }
    return json.dumps(_masked(document, mask), indent=2, ensure_ascii=False) + "\n"


# HTML


# The 16 standard colours as a dark terminal shows them; rich's defaults are dull on a page.
THEME = TerminalTheme(
    (15, 18, 16),
    (214, 219, 212),
    [
        (12, 12, 12),
        (255, 107, 107),
        (95, 211, 95),
        (229, 192, 80),
        (97, 175, 239),
        (214, 112, 214),
        (86, 196, 210),
        (220, 220, 220),
    ],
    [
        (118, 118, 118),
        (255, 135, 135),
        (135, 255, 135),
        (255, 225, 110),
        (130, 190, 255),
        (240, 140, 240),
        (120, 230, 240),
        (255, 255, 255),
    ],
)


def _colour(color) -> str:
    if color.name in ("white", "bright_white"):
        return "#ffffff"
    return color.get_truecolor(THEME).hex


def css_for(style: str) -> str:
    """A rich style string as inline CSS, so tables keep their terminal colours."""
    if not style:
        return ""
    try:
        parsed = Style.parse(style)
    except Exception:  # an unknown style must not break the report
        return ""
    parts = []
    if parsed.color is not None:
        parts.append(f"color:{_colour(parsed.color)}")
    if parsed.bgcolor is not None:
        parts.append(f"background:{_colour(parsed.bgcolor)}")
    if parsed.bold:
        parts.append("font-weight:700")
    if parsed.italic:
        parts.append("font-style:italic")
    return ";".join(parts)


def _label(status: Status) -> str:
    return STATUS_STYLE[status][0]


def _badge(status: Status) -> str:
    return (
        f'<span class="badge" style="{css_for(STATUS_STYLE[status][1])}">'
        f"{html.escape(_label(status))}</span>"
    )


def _chips(found: dict[Status, int], skip_ok: bool = False) -> str:
    chips = []
    for status in ORDER:
        if skip_ok and status == Status.OK:
            continue
        number = found.get(status, 0)
        if number:
            chips.append(f'<span class="chip s-{status.value}">{number} {_label(status)}</span>')
    return "".join(chips) or '<span class="chip">nothing to report</span>'


def _e(value: str | None, mask: Mask) -> str:
    return html.escape(mask(value or ""))


def _table(table: Table, mask: Mask) -> str:
    rows = []
    previous = None
    for index, row in enumerate(table.rows):
        styles = table.styles[index] if index < len(table.styles) else []
        start = table.grouped and row and row[0] and row[0] != previous
        if table.grouped and row and row[0]:
            previous = row[0]
        cells = []
        for col, value in enumerate(row):
            shown = value
            if table.grouped and col == 0 and not start:
                shown = ""
            style = css_for(styles[col]) if col < len(styles) else ""
            attr = f' style="{style}"' if style else ""
            cells.append(f"<td{attr}>{_e(shown, mask)}</td>")
        cls = ' class="group"' if start and index else ""
        rows.append(f"<tr{cls}>{''.join(cells)}</tr>")
    head = "".join(f"<th>{html.escape(c)}</th>" for c in table.columns)
    caption = f'<p class="caption">{_e(table.caption, mask)}</p>' if table.caption else ""
    as_markdown = markdown.table(table.columns, table.rows, grouped=table.grouped)
    copy = (
        f'<pre class="md hidden">{_e(as_markdown, mask)}</pre>'
        '<button type="button" class="copy md-copy" title="Copy this table as Markdown">'
        "Copy as Markdown</button>"
    )
    return (
        f'<div class="table"><div class="table-head"><h4>{html.escape(table.title)}</h4>'
        f"{copy}</div>"
        f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"
        f"{caption}</div>"
    )


# In text that is already escaped, so a quote is an entity that ends the URL.
URL = re.compile(r"https?://(?:(?!&(?:quot|#x27|#39|lt|gt);)[^\s<>])*[\w/]")


def _linked(escaped: str) -> str:
    """Escaped text with its URLs made clickable."""
    return URL.sub(lambda m: f'<a href="{m[0]}" rel="noreferrer">{m[0]}</a>', escaped)


def _rows(finding: Finding, attrs, mask: Mask) -> list[tuple[str, str]]:
    rows = []
    if "affected_url" in attrs:
        rows.append(("URL", f'<span class="url">{_e(finding.affected_url, mask)}</span>'))
    if "observed" in attrs and finding.observed:
        rows.append(("Observed", f"<pre>{_e(finding.observed, mask)}</pre>"))
    if "expected" in attrs and finding.expected:
        rows.append(("Expected", _e(finding.expected, mask)))
    if "why_it_matters" in attrs:
        rows.append(("Why", f'<div class="why">{_e(finding.why_it_matters, mask)}</div>'))
    if "remediation" in attrs and finding.remediation:
        fix = _linked(_e(finding.remediation, mask))
        rows.append(("Fix", f'<div class="why">{fix}</div>'))
    if "reproduce" in attrs and finding.reproduce:
        commands = "".join(
            f'<div class="cmd"><pre>{_e(cmd, mask)}</pre>'
            '<button type="button" class="copy" title="Copy">Copy</button></div>'
            for cmd in finding.reproduce
        )
        rows.append(("Reproduce", commands))
    if "markdown" in attrs and finding.markdown:
        rows.append(
            (
                "Markdown",
                f'<div class="cmd"><pre class="md">{_e(finding.markdown, mask)}</pre>'
                '<button type="button" class="copy" title="Copy">Copy</button></div>',
            )
        )
    if "manual_steps" in attrs and finding.manual_steps:
        steps = "".join(f"<li>{_e(step, mask)}</li>" for step in finding.manual_steps)
        rows.append(("Manual steps", f"<ol>{steps}</ol>"))
    if "references" in attrs and finding.references:
        links = "".join(
            f'<li><a href="{_e(ref, mask)}" rel="noreferrer">{_e(ref, mask)}</a></li>'
            for ref in finding.references
        )
        rows.append(("References", f"<ul>{links}</ul>"))
    return rows


def _dl(rows: list[tuple[str, str]]) -> str:
    if not rows:
        return ""
    return "<dl>" + "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in rows) + "</dl>"


ALL_FIELDS = ("affected_url", *(attr for _, attr in estate.FIELDS))


def _finding(finding, target_index: int, mask: Mask) -> str:
    rows = _rows(finding, ALL_FIELDS, mask)
    body = "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in rows)
    finding_id = f'<span class="fid">{html.escape(finding.finding_id)}</span>'
    search = _e(f"{finding.title} {finding.affected_url} {finding.finding_id}".lower(), mask)
    return (
        f'<details class="finding" data-status="{finding.status.value}" '
        f'data-module="{html.escape(finding.module)}" data-target="{target_index}" '
        f'data-search="{search}">'
        f"<summary>{_badge(finding.status)}{finding_id}"
        f'<span class="title">{_e(finding.title, mask)}</span></summary><dl>{body}</dl></details>'
    )


def _module(module: ModuleResult, target_index: int, mask: Mask) -> str:
    parts = [
        f'<section class="module" data-module="{html.escape(module.module)}" '
        f'data-target="{target_index}">',
        f"<h3>{html.escape(module.module)}{_chips(counts([module]), skip_ok=True)}</h3>",
    ]
    if module.not_assessed_reason:
        parts.append(f'<p class="na">Not assessed: {_e(module.not_assessed_reason, mask)}</p>')
    parts.extend(_table(table, mask) for table in module.tables)
    ordered = sorted(module.findings, key=lambda f: (ORDER.index(f.status), f.finding_id))
    parts.extend(_finding(finding, target_index, mask) for finding in ordered)
    parts.append("</section>")
    return "".join(parts)


def _target(result: TargetResult, index: int, mask: Mask) -> str:
    if result.skipped_reason:
        return (
            f'<section class="target" data-target="{index}"><h2>{_e(result.target, mask)}</h2>'
            f'<p class="na">Skipped: {_e(result.skipped_reason, mask)}</p></section>'
        )
    facts = [
        ("IPs", ", ".join(result.ips) + (f" ({result.cdn})" if result.cdn else "")),
        ("Pinned IP", result.pinned_ip or ""),
        ("Technology", ", ".join(result.tech_summary)),
        ("WAF", result.waf_summary or ""),
        ("TLS", result.tls_summary or ""),
        ("Header grade", result.grade or ""),
        (
            "Sent",
            f"{result.requests_sent} requests, {result.pages_browsed} browser loads, "
            f"{result.duration:.0f} s",
        ),
    ]
    if result.interrupted:
        facts.append(("Interrupted", "results are partial"))
    grid = "".join(f"<dt>{k}</dt><dd>{_e(v, mask)}</dd>" for k, v in facts if v)
    modules = "".join(_module(m, index, mask) for m in result.modules)
    skipped = ""
    if result.skipped_urls:
        items = "".join(f"<li>{_e(u, mask)}</li>" for u in result.skipped_urls)
        skipped = (
            f'<h4>Not requested (look like actions such as logout)</h4><ul class="na">{items}</ul>'
        )
    return (
        f'<section class="target" data-target="{index}">'
        f"<h2>{_e(result.target, mask)}{_chips(counts(result.modules), skip_ok=True)}</h2>"
        f'<dl class="facts">{grid}</dl>{modules}{skipped}</section>'
    )


# Several targets: overview, each finding once, shared infrastructure


def _matrix(results: list[TargetResult], groups: list[Group], names: list[str], mask: Mask) -> str:
    columns = estate.scanned(results)
    head = "".join(f"<th>{_e(names[i], mask)}</th>" for i in columns)
    rows = []
    for group in groups:
        if group.status not in estate.MATRIX:
            continue
        cells = []
        for index in columns:
            status = group.status_on(index)
            if status is None or status == Status.OK:
                cells.append('<td class="dot">&middot;</td>')
            else:
                cells.append(
                    f'<td><span class="cell s-{status.value}">{estate.SHORT[status]}</span></td>'
                )
        rows.append(
            f'<tr><td class="fid">{html.escape(group.finding_id)}</td>'
            f"<td>{_e(group.title, mask)}</td>{''.join(cells)}</tr>"
        )
    if not rows:
        rows.append(f'<tr><td></td><td>nothing to report</td>{"<td></td>" * len(columns)}</tr>')
    totals = []
    found = [counts(results[i].modules) for i in columns]
    for label, status in (
        ("Manual checks", Status.MANUAL_CHECK),
        ("Not assessed", Status.NOT_ASSESSED),
    ):
        values = "".join(f'<td class="dot">{c.get(status, 0)}</td>' for c in found)
        totals.append(f'<tr class="group"><td></td><td class="na">{label}</td>{values}</tr>')
    sent = "".join(f'<td class="dot">{results[i].requests_sent}</td>' for i in columns)
    totals.append(f'<tr><td></td><td class="na">Requests sent</td>{sent}</tr>')
    if any(results[i].grade for i in columns):
        grades = "".join(
            f'<td class="grade">{html.escape((results[i].grade or "-").split(" ")[0])}</td>'
            for i in columns
        )
        totals.append(f'<tr><td></td><td class="na">Header grade</td>{grades}</tr>')
    skipped = "".join(
        f'<p class="na">Skipped {_e(names[i], mask)}: {_e(r.skipped_reason, mask)}</p>'
        for i, r in enumerate(results)
        if r.skipped_reason
    )
    return (
        '<h2>Overview</h2><div class="table"><table class="matrix">'
        f"<thead><tr><th>ID</th><th>Finding</th>{head}</tr></thead>"
        f"<tbody>{''.join(rows)}{''.join(totals)}</tbody></table></div>{skipped}"
    )


def _group(group: Group, names: list[str], total: int, mask: Mask) -> str:
    same, differ = estate.split_fields(group)
    first = group.instances[0][1]
    above = _dl(_rows(first, [a for a in same if a in estate.ABOVE], mask))
    below = _dl(_rows(first, [a for a in same if a not in estate.ABOVE], mask))
    blocks = []
    for index, finding in group.instances:
        badge = _badge(finding.status) if finding.status != group.status else ""
        rows = _dl(_rows(finding, ["affected_url", *differ], mask))
        blocks.append(f'<div class="instance"><h5>{_e(names[index], mask)}{badge}</h5>{rows}</div>')
    spread = f"{len(group.targets)} of {total} targets"
    if estate.identical(group):
        spread += ", same result"
    targets = " ".join(str(i) for i in group.targets)
    search = " ".join(
        [group.title, group.finding_id, *(names[i] for i in group.targets)]
        + [f.affected_url for _, f in group.instances]
    )
    return (
        f'<details class="finding group" data-status="{group.status.value}" '
        f'data-module="{html.escape(group.module)}" data-targets="{targets}" '
        f'data-search="{_e(search.lower(), mask)}">'
        f'<summary>{_badge(group.status)}<span class="fid">{html.escape(group.finding_id)}</span>'
        f'<span class="title">{_e(group.title, mask)}</span>'
        f'<span class="spread">{spread}</span></summary>'
        f"{above}{''.join(blocks)}{below}</details>"
    )


def _shared(shared: list[Shared], names: list[str], mask: Mask) -> str:
    if not shared:
        return ""
    parts = ["<h2>Shared infrastructure</h2>"]
    for item in shared:
        facts = [("Targets", ", ".join(names[i] for i in item.targets)), *item.facts]
        grid = "".join(f"<dt>{k}</dt><dd>{_e(v, mask)}</dd>" for k, v in facts)
        tables = "".join(_table(table, mask) for _, table in item.tables)
        parts.append(
            f'<section class="shared"><h4>Shared by {len(item.targets)} targets</h4>'
            f'<dl class="facts">{grid}</dl>{tables}</section>'
        )
    return "".join(parts)


def _by_finding(results: list[TargetResult], mask: Mask) -> str:
    groups, shared = estate.prepare(results)
    names = estate.labels(results)
    total = len(estate.scanned(results))
    findings = "".join(_group(g, names, total, mask) for g in groups)
    return (
        f"{_matrix(results, groups, names, mask)}"
        f"<h2>Findings across {total} targets</h2>{findings}"
        f"{_shared(shared, names, mask)}"
    )


VIEWS = (
    '<span class="views"><button type="button" class="view on" data-view="finding">'
    'By finding</button><button type="button" class="view" data-view="target">'
    "By target</button></span>"
)


def to_html(results: list[TargetResult], settings: Settings, mask: Mask) -> str:
    total: dict[Status, int] = {}
    for result in results:
        for status, number in counts(result.modules).items():
            total[status] = total.get(status, 0) + number
    status_css = "".join(f".s-{s.value}{{{css_for(STATUS_STYLE[s][1])}}}" for s in ORDER)
    toggles = "".join(
        f'<label class="toggle"><input type="checkbox" value="{s.value}"'
        f'{"" if s == Status.OK else " checked"}>{_badge(s)}'
        f'<span class="n">{total.get(s, 0)}</span></label>'
        for s in ORDER
    )
    target_options = "".join(
        f'<option value="{i}">{_e(r.target, mask)}</option>' for i, r in enumerate(results)
    )
    module_names = sorted({m.module for r in results for m in r.modules})
    module_options = "".join(
        f'<option value="{html.escape(m)}">{html.escape(m)}</option>' for m in module_names
    )
    scanned = sum(1 for r in results if not r.skipped_reason)
    body = "".join(_target(r, i, mask) for i, r in enumerate(results))
    views = ""
    if estate.is_estate(results):
        views = VIEWS
        body = (
            f'<div id="view-finding">{_by_finding(results, mask)}</div>'
            f'<div id="view-target" class="hidden">{body}</div>'
        )
    return TEMPLATE.format(
        version=html.escape(__version__),
        generated=html.escape(datetime.now(UTC).strftime("%Y-%m-%d %H:%M")),
        scanned=scanned,
        plural="" if scanned == 1 else "s",
        chips=_chips(total, skip_ok=True),
        status_css=status_css,
        toggles=toggles,
        target_options=target_options,
        module_options=module_options,
        body=body,
        views=views,
        script=SCRIPT,
        csp=CSP,
    )


# No external fonts, scripts or styles: the report opens offline and can be attached as is.
TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="ProbeGoblin {version}">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>ProbeGoblin report</title>
<style>
:root {{ color-scheme: dark; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #0f1210; color: #d6dbd4;
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
header {{ padding: 20px 28px 12px; border-bottom: 1px solid #26302a; }}
h1 {{ margin: 0; font-size: 22px; color: #8fdc5a; letter-spacing: .3px; }}
.meta {{ color: #8a958c; margin-top: 4px; }}
.controls {{ position: sticky; top: 0; z-index: 2; background: #141915ee;
  backdrop-filter: blur(4px); padding: 10px 28px; border-bottom: 1px solid #26302a;
  display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; }}
.toggle {{ display: inline-flex; align-items: center; gap: 4px; cursor: pointer; }}
.toggle input {{ margin: 0; }}
.toggle .n {{ color: #8a958c; font-size: 12px; }}
select, input[type=search], button {{ background: #1b221d; color: #d6dbd4;
  border: 1px solid #344036; border-radius: 6px; padding: 4px 8px; font: inherit; }}
button {{ cursor: pointer; }}
button:hover {{ border-color: #5ab83a; }}
main {{ padding: 8px 28px 40px; }}
h2 {{ font-size: 18px; color: #b6f07a; margin: 26px 0 6px; word-break: break-all; }}
h3 {{ font-size: 15px; color: #8fdc5a; margin: 18px 0 6px; padding-top: 10px;
  border-top: 1px solid #222b24; }}
h4 {{ font-size: 13px; color: #b9c4bb; margin: 10px 0 4px; }}
.chip {{ display: inline-block; margin-left: 8px; padding: 1px 7px; border-radius: 10px;
  font-size: 12px; font-weight: 600; vertical-align: middle; }}
.badge {{ display: inline-block; min-width: 92px; text-align: center; padding: 1px 6px;
  border-radius: 4px; font-size: 11px; letter-spacing: .4px; margin-right: 8px; }}
{status_css}
dl.facts {{ display: grid; grid-template-columns: max-content 1fr; gap: 2px 16px; margin: 6px 0; }}
dl.facts dt {{ color: #8fdc5a; font-weight: 600; }}
dl.facts dd {{ margin: 0; }}
details.finding {{ background: #151b17; border: 1px solid #232c25; border-radius: 8px;
  margin: 6px 0; }}
details.finding[open] {{ border-color: #3a4a3d; }}
details.finding summary {{ cursor: pointer; padding: 7px 10px; list-style: none;
  display: flex; align-items: center; }}
details.finding summary::-webkit-details-marker {{ display: none; }}
.fid {{ color: #7d887f; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px;
  margin-right: 10px; min-width: 64px; }}
.title {{ font-weight: 600; }}
details.finding dl {{ display: grid; grid-template-columns: 110px 1fr; gap: 6px 12px;
  margin: 0; padding: 4px 12px 12px; }}
details.finding dt {{ color: #8a958c; }}
details.finding dd {{ margin: 0; min-width: 0; }}
pre {{ margin: 0; white-space: pre-wrap; word-break: break-word;
  font: 12.5px/1.45 ui-monospace, Menlo, Consolas, monospace; }}
.why {{ white-space: pre-wrap; overflow-x: auto; }}
.why a {{ white-space: nowrap; }}
.url {{ word-break: break-all; }}
.cmd {{ display: flex; gap: 8px; align-items: flex-start; background: #0c100d;
  border: 1px solid #222b24; border-radius: 6px; padding: 6px 8px; margin-bottom: 4px; }}
.cmd pre {{ flex: 1; color: #5fd7d7; }}
.copy {{ font-size: 11px; padding: 2px 8px; }}
.table-head {{ display: flex; align-items: center; gap: 12px; }}
.md-copy {{ font-weight: 400; }}
pre.md {{ color: #d6dbd4; }}
ol, ul {{ margin: 0; padding-left: 20px; }}
a {{ color: #7fb6ff; }}
.na {{ color: #8a958c; }}
.table {{ margin: 8px 0 12px; overflow-x: auto; }}
table {{ border-collapse: collapse; font-size: 12.5px; }}
th {{ text-align: left; color: #8fdc5a; border-bottom: 1px solid #3a4a3d; padding: 4px 10px; }}
td {{ padding: 2px 10px; vertical-align: top; border-bottom: 1px solid #1b221d; }}
tr.group td {{ border-top: 1px solid #3a4a3d; }}
.caption {{ color: #8a958c; font-size: 12px; margin: 4px 0 0; }}
.hidden {{ display: none !important; }}
.views {{ display: inline-flex; }}
.view {{ border-radius: 0; }}
.view:first-child {{ border-radius: 6px 0 0 6px; }}
.view:last-child {{ border-radius: 0 6px 6px 0; border-left: 0; }}
.view.on {{ background: #2c4a2f; border-color: #5ab83a; }}
.spread {{ margin-left: auto; color: #8a958c; font-size: 12px; padding-left: 12px; }}
.instance {{ margin: 2px 12px 8px; padding: 4px 0 0 10px; border-left: 2px solid #2c4a2f; }}
.instance h5 {{ margin: 0 0 2px; font-size: 13px; color: #b6f07a; }}
.instance h5 .badge {{ margin-left: 10px; }}
.instance dl {{ padding: 2px 0 4px !important; }}
table.matrix td, table.matrix th {{ text-align: center; }}
table.matrix td:nth-child(2), table.matrix th:nth-child(2) {{ text-align: left; }}
.cell {{ display: inline-block; min-width: 44px; padding: 0 6px; border-radius: 4px;
  font-size: 11px; font-weight: 700; }}
td.dot {{ color: #5c675e; }}
td.grade {{ font-weight: 700; color: #b6f07a; }}
section.shared {{ background: #121813; border: 1px solid #232c25; border-radius: 8px;
  padding: 4px 12px 8px; margin: 8px 0; }}
@media print {{
  .controls {{ display: none; }}
  body {{ background: #fff; color: #000; }}
  details.finding {{ break-inside: avoid; }}
}}
</style>
</head>
<body>
<header>
<h1>ProbeGoblin report</h1>
<div class="meta">ProbeGoblin {version} &middot; {generated} UTC &middot; {scanned} target{plural}
{chips}</div>
</header>
<div class="controls">
{toggles}
<select id="target"><option value="">All targets</option>{target_options}</select>
<select id="module"><option value="">All modules</option>{module_options}</select>
<input id="search" type="search" placeholder="Search titles and URLs">
{views}
<button type="button" id="expand">Expand all</button>
<button type="button" id="collapse">Collapse all</button>
</div>
<main>
{body}
</main>
<script>{script}</script>
</body>
</html>
"""

# The report's only script. Kept apart from TEMPLATE so its hash can go in the page's CSP.
SCRIPT = """
(() => {
  const $ = (s) => document.querySelector(s);
  const all = (s) => Array.from(document.querySelectorAll(s));
  const apply = () => {
    const shown = new Set(all('.toggle input:checked').map((i) => i.value));
    const target = $('#target').value;
    const inTarget = (d) => !target
      || (d.dataset.targets || d.dataset.target || '').split(' ').includes(target);
    const module = $('#module').value;
    const text = $('#search').value.trim().toLowerCase();
    all('details.finding').forEach((d) => {
      const ok = shown.has(d.dataset.status)
        && inTarget(d)
        && (!module || d.dataset.module === module)
        && (!text || d.dataset.search.includes(text));
      d.classList.toggle('hidden', !ok);
    });
    all('section.module').forEach((s) => {
      const ok = (!target || s.dataset.target === target)
        && (!module || s.dataset.module === module);
      s.classList.toggle('hidden', !ok);
    });
    all('section.target').forEach((s) => {
      s.classList.toggle('hidden', !!target && s.dataset.target !== target);
    });
  };
  all('button.view').forEach((b) => b.addEventListener('click', () => {
    all('button.view').forEach((o) => o.classList.toggle('on', o === b));
    $('#view-finding').classList.toggle('hidden', b.dataset.view !== 'finding');
    $('#view-target').classList.toggle('hidden', b.dataset.view !== 'target');
  }));
  all('.toggle input').forEach((i) => i.addEventListener('change', apply));
  ['#target', '#module'].forEach((s) => $(s).addEventListener('change', apply));
  $('#search').addEventListener('input', apply);
  const openAll = (open) => all('details.finding:not(.hidden)').forEach((d) => (d.open = open));
  $('#expand').addEventListener('click', () => openAll(true));
  $('#collapse').addEventListener('click', () => openAll(false));
  const copy = (text) => {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    const area = document.createElement('textarea');
    area.value = text; document.body.appendChild(area); area.select();
    document.execCommand('copy'); area.remove();
    return Promise.resolve();
  };
  all('button.copy').forEach((b) => b.addEventListener('click', () => {
    const label = b.textContent;
    copy(b.previousElementSibling.textContent).then(() => {
      b.textContent = 'Copied'; setTimeout(() => (b.textContent = label), 1200);
    });
  }));
  apply();
})();
"""
CSP = _csp()
