"""
report_generator.py — render a filled-in incident-report YAML file into
the standardized Markdown report format (docs/incident_report_template.md),
and compute simple summary statistics across a folder of completed
reports. Every number compute_stats produces comes from real YAML data
files that exist on disk — an empty folder reports zero, never a
plausible-looking placeholder.

Usage:
    python report_generator.py incident_01_data.yaml --out reports/INC-01.md
    python report_generator.py --stats reports/data/ --out reports/SUMMARY.md
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

REQUIRED_FIELDS = [
    "incident_id", "title", "detection_rule_ids", "severity",
    "affected_host", "affected_user", "classification",
]

OPTIONAL_FIELDS_DEFAULT = (
    "summary", "alert_timestamp", "timeline", "evidence", "investigation",
    "attack_mapping", "impact", "containment", "remediation",
    "lessons_learned", "final_disposition",
)

REPORT_TEMPLATE = """\
# Incident Report: {incident_id} — {title}

## Incident Summary
{summary}

## Detection
- **Detection rule(s):** {detection_rule_ids}
- **Alert timestamp:** {alert_timestamp}

## Timeline
{timeline}

## Affected Host
{affected_host}

## Affected User
{affected_user}

## Evidence
{evidence}

## Investigation
{investigation}

## MITRE ATT&CK Mapping
{attack_mapping}

## Classification
{classification}

## Impact
{impact}

## Containment
{containment}

## Remediation
{remediation}

## Lessons Learned
{lessons_learned}

## Final Disposition
{final_disposition}
"""


def load_incident_data(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    missing = [field for field in REQUIRED_FIELDS if not data.get(field)]
    if missing:
        raise ValueError(f"{path}: missing required field(s): {', '.join(missing)}")
    return data


def _fmt_list(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)


def render_report(data: dict[str, Any]) -> str:
    filled: dict[str, Any] = dict(data)
    filled["detection_rule_ids"] = _fmt_list(data.get("detection_rule_ids", ""))
    for optional in OPTIONAL_FIELDS_DEFAULT:
        if not filled.get(optional):
            filled[optional] = "_TODO — REQUIRES LOCAL VERIFICATION_"
    return REPORT_TEMPLATE.format(**filled)


def compute_stats(reports_dir: str | Path) -> dict[str, Any]:
    """Real statistics from real filled-in *.yaml incident data files in
    reports_dir. Never fabricated: an empty/missing directory yields
    total_incidents=0 and empty breakdowns, not a plausible guess."""
    reports_dir = Path(reports_dir)
    yaml_files = sorted(reports_dir.glob("*.yaml")) if reports_dir.is_dir() else []

    severities: Counter[str] = Counter()
    classifications: Counter[str] = Counter()
    rule_ids: Counter[str] = Counter()

    for yf in yaml_files:
        data = yaml.safe_load(yf.read_text(encoding="utf-8")) or {}
        if data.get("severity"):
            severities[str(data["severity"])] += 1
        if data.get("classification"):
            classifications[str(data["classification"])] += 1
        for rid in data.get("detection_rule_ids", []) or []:
            rule_ids[str(rid)] += 1

    return {
        "total_incidents": len(yaml_files),
        "by_severity": dict(severities),
        "by_classification": dict(classifications),
        "by_detection_rule": dict(rule_ids),
    }


def render_stats_markdown(stats: dict[str, Any]) -> str:
    lines = ["# BlueWatch — incident summary statistics", "", f"**Total incidents documented:** {stats['total_incidents']}", ""]
    for label, key in [("By severity", "by_severity"), ("By classification", "by_classification"), ("By detection rule", "by_detection_rule")]:
        lines.append(f"## {label}")
        rows: dict[str, int] = stats[key]
        if not rows:
            lines.append("_No data yet._")
        else:
            for k, v in sorted(rows.items()):
                lines.append(f"- {k}: {v}")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render an incident report from YAML, or compute stats across a folder of them.")
    parser.add_argument("input", nargs="?", help="Path to one incident's YAML data file")
    parser.add_argument("--stats", metavar="DIR", help="Compute summary statistics across *.yaml files in DIR instead")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    if args.stats:
        stats = compute_stats(args.stats)
        Path(args.out).write_text(render_stats_markdown(stats), encoding="utf-8")
        print(f"stats for {stats['total_incidents']} incident(s) written to {args.out}")
        return 0

    if not args.input:
        parser.error("input YAML file is required unless --stats is given")

    data = load_incident_data(args.input)
    report = render_report(data)
    Path(args.out).write_text(report, encoding="utf-8")
    print(f"report for {data['incident_id']} written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
