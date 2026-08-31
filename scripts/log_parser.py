"""
log_parser.py — normalize exported Wazuh alerts into a flat, analyst-friendly table.

Wazuh alerts export as JSON Lines (one JSON object per line) — either the
manager's own /var/ossec/logs/alerts/alerts.json, or an export from the
dashboard's Discover view. This script reads that format and produces a
flat CSV with one row per alert, keeping the fields an analyst actually
triages against day to day.

Usage:
    python log_parser.py alerts.json --out incident_01.csv
    python log_parser.py alerts.json --rule-id 100010 100011 --out incident_01.csv
    python log_parser.py alerts.json --min-level 10 --out high_severity.csv

REQUIRES LOCAL VERIFICATION: tested here against synthetic fixture data
shaped like a real Wazuh alert (tests/fixtures/sample_alerts.jsonl) —
never against this lab's own real alert export, because none exists yet.
Once you have a real export, sanity-check a handful of rows by hand
before trusting the CSV for a report.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any, Iterable

FIELDNAMES = [
    "timestamp", "rule_id", "rule_level", "rule_description",
    "agent_name", "agent_ip", "location", "decoder",
    "srcip", "srcuser", "dstuser", "mitre_ids", "full_log",
]


def parse_alerts_file(path: str | Path) -> list[dict[str, Any]]:
    """Read a Wazuh alerts JSON-lines file, skipping malformed lines.

    Returns raw (un-normalized) alert dicts in file order. A malformed
    line is skipped with a warning on stderr rather than aborting the
    whole parse — one bad line in a multi-day export shouldn't cost you
    every alert around it.
    """
    path = Path(path)
    alerts: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for lineno, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError as exc:
                print(f"warning: {path}:{lineno}: skipping malformed line ({exc})", file=sys.stderr)
    return alerts


def _get(d: dict, *path_parts: str, default: Any = "") -> Any:
    """Safe nested-dict lookup: _get(alert, 'rule', 'id') ~ alert.get('rule', {}).get('id')."""
    cur: Any = d
    for part in path_parts:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(part, default)
    return cur if cur is not None else default


def normalize_alert(raw: dict[str, Any]) -> dict[str, Any]:
    """Flatten one raw Wazuh alert dict into the fixed FIELDNAMES schema."""
    mitre_ids = _get(raw, "rule", "mitre", "id", default=[])
    if isinstance(mitre_ids, list):
        mitre_ids = ";".join(str(m) for m in mitre_ids)

    return {
        "timestamp": raw.get("timestamp", ""),
        "rule_id": _get(raw, "rule", "id"),
        "rule_level": _get(raw, "rule", "level"),
        "rule_description": _get(raw, "rule", "description"),
        "agent_name": _get(raw, "agent", "name"),
        "agent_ip": _get(raw, "agent", "ip"),
        "location": raw.get("location", ""),
        "decoder": _get(raw, "decoder", "name"),
        "srcip": _get(raw, "data", "srcip"),
        "srcuser": _get(raw, "data", "srcuser"),
        "dstuser": _get(raw, "data", "dstuser"),
        "mitre_ids": mitre_ids,
        "full_log": raw.get("full_log", ""),
    }


def normalize_alerts(raw_alerts: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [normalize_alert(a) for a in raw_alerts]


def filter_by_rule_id(alerts: list[dict[str, Any]], rule_ids: Iterable[str]) -> list[dict[str, Any]]:
    wanted = {str(r) for r in rule_ids}
    return [a for a in alerts if str(a.get("rule_id", "")) in wanted]


def filter_by_min_level(alerts: list[dict[str, Any]], min_level: int) -> list[dict[str, Any]]:
    def level_of(a: dict[str, Any]) -> int:
        try:
            return int(a.get("rule_level") or 0)
        except (TypeError, ValueError):
            return 0

    return [a for a in alerts if level_of(a) >= min_level]


def write_csv(alerts: list[dict[str, Any]], out_path: str | Path) -> None:
    out_path = Path(out_path)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        for row in alerts:
            writer.writerow({k: row.get(k, "") for k in FIELDNAMES})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalize a Wazuh alerts JSON-lines export into a flat CSV.")
    parser.add_argument("alerts_file", help="Path to a Wazuh alerts JSON-lines export")
    parser.add_argument("--rule-id", nargs="+", default=None, help="Keep only these rule IDs")
    parser.add_argument("--min-level", type=int, default=None, help="Keep only alerts at or above this level")
    parser.add_argument("--out", required=True, help="Output CSV path")
    args = parser.parse_args(argv)

    raw = parse_alerts_file(args.alerts_file)
    alerts = normalize_alerts(raw)

    if args.rule_id:
        alerts = filter_by_rule_id(alerts, args.rule_id)
    if args.min_level is not None:
        alerts = filter_by_min_level(alerts, args.min_level)

    write_csv(alerts, args.out)
    print(f"{len(alerts)} alert(s) written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
