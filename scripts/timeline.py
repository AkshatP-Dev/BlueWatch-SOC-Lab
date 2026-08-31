"""
timeline.py — turn a curated list of timestamped events into a
chronological Markdown timeline, the same format ARCHITECTURE's incident
walkthroughs and INVESTIGATION_PLAYBOOK.md use for INC-01 and INC-03/04.

Input is a SMALL CSV the analyst curates by hand while investigating —
not the full raw alert export (that's log_parser.py's job). Two required
columns: `timestamp` (ISO-8601, e.g. 2026-08-29T10:01:02) and `event` (a
short description). An optional `source` column (e.g. "auth.log", "Wazuh
alert") is included in the rendered table when present.

Usage:
    python timeline.py incident_01_events.csv --out incident_01_timeline.md
"""
from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


@dataclass
class Event:
    timestamp: datetime
    description: str
    source: str = ""


def load_events(path: str | Path) -> list[Event]:
    path = Path(path)
    events: list[Event] = []
    with path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames or []
        if "timestamp" not in fieldnames or "event" not in fieldnames:
            raise ValueError("input CSV must have 'timestamp' and 'event' columns")
        for row in reader:
            ts_raw = (row.get("timestamp") or "").strip()
            try:
                ts = datetime.fromisoformat(ts_raw)
            except ValueError as exc:
                raise ValueError(f"could not parse timestamp {ts_raw!r} as ISO-8601") from exc
            events.append(
                Event(
                    timestamp=ts,
                    description=(row.get("event") or "").strip(),
                    source=(row.get("source") or "").strip(),
                )
            )
    return events


def sort_events(events: list[Event]) -> list[Event]:
    return sorted(events, key=lambda e: e.timestamp)


def _format_delta(delta_seconds: float) -> str:
    sign = "+" if delta_seconds >= 0 else "-"
    delta_seconds = abs(delta_seconds)
    if delta_seconds < 60:
        return f"{sign}{delta_seconds:.0f}s"
    minutes, seconds = divmod(int(delta_seconds), 60)
    return f"{sign}{minutes}m{seconds:02d}s"


def render_markdown_timeline(events: list[Event], title: str = "Incident timeline") -> str:
    events = sort_events(events)
    lines = [f"# {title}", ""]
    if not events:
        lines.append("_No events._")
        return "\n".join(lines)

    has_source = any(e.source for e in events)
    if has_source:
        lines += ["| Time | Gap | Source | Event |", "|---|---|---|---|"]
    else:
        lines += ["| Time | Gap | Event |", "|---|---|---|"]

    prev = None
    for e in events:
        gap = "—" if prev is None else _format_delta((e.timestamp - prev).total_seconds())
        ts_str = e.timestamp.strftime("%H:%M:%S")
        if has_source:
            lines.append(f"| {ts_str} | {gap} | {e.source} | {e.description} |")
        else:
            lines.append(f"| {ts_str} | {gap} | {e.description} |")
        prev = e.timestamp

    total_seconds = (events[-1].timestamp - events[0].timestamp).total_seconds()
    lines += ["", f"_Total span: {_format_delta(total_seconds).lstrip('+')}, {len(events)} events._"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render a chronological Markdown timeline from a curated event CSV.")
    parser.add_argument("events_file", help="CSV with 'timestamp', 'event', optional 'source' columns")
    parser.add_argument("--title", default="Incident timeline")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    events = load_events(args.events_file)
    markdown = render_markdown_timeline(events, title=args.title)
    Path(args.out).write_text(markdown, encoding="utf-8")
    print(f"{len(events)} event(s) written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
