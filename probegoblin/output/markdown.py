"""Tables as Markdown, to paste into a report."""

from __future__ import annotations


def _cell(value: str) -> str:
    return " ".join(str(value).split()).replace("|", "\\|") or "-"


def table(columns: list[str], rows: list[list[str]], grouped: bool | int = False) -> str:
    """A GitHub-style pipe table. With grouped, a first-column value repeated on the next rows
    is left blank there, as in the terminal and HTML. An int blanks that many leading columns,
    so a library's version and fix are written once above its advisories."""
    width = int(grouped)
    out = [
        "| " + " | ".join(_cell(c) for c in columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    previous = None
    for row in rows:
        cells = [_cell(v) for v in row]
        if width and row and row[0] == previous:
            cells[:width] = [" "] * width
        previous = row[0] if row else None
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out)
