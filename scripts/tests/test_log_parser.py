from conftest import FIXTURES_DIR

import log_parser


ALERTS_FIXTURE = FIXTURES_DIR / "sample_alerts.jsonl"


def test_parse_alerts_file_skips_malformed_lines(capsys):
    alerts = log_parser.parse_alerts_file(ALERTS_FIXTURE)
    # 7 lines in the fixture, 1 deliberately malformed -> 6 valid alerts.
    assert len(alerts) == 6
    captured = capsys.readouterr()
    assert "malformed line" in captured.err


def test_normalize_alert_flattens_nested_fields():
    raw = {
        "timestamp": "2026-08-29T10:01:46.552+0000",
        "rule": {"id": "100011", "level": 12, "description": "DET-02 fires", "mitre": {"id": ["T1110", "T1078.003"]}},
        "agent": {"name": "socsrv", "ip": "192.168.56.10"},
        "location": "/var/log/auth.log",
        "decoder": {"name": "sshd"},
        "data": {"srcip": "192.168.56.1", "srcuser": "labuser"},
        "full_log": "Accepted password for labuser",
    }
    row = log_parser.normalize_alert(raw)
    assert row["rule_id"] == "100011"
    assert row["rule_level"] == 12
    assert row["agent_name"] == "socsrv"
    assert row["srcuser"] == "labuser"
    assert row["mitre_ids"] == "T1110;T1078.003"


def test_normalize_alert_handles_missing_fields_without_crashing():
    row = log_parser.normalize_alert({})
    assert row["rule_id"] == ""
    assert row["mitre_ids"] == ""
    assert row["full_log"] == ""


def test_filter_by_rule_id():
    alerts = log_parser.normalize_alerts(log_parser.parse_alerts_file(ALERTS_FIXTURE))
    filtered = log_parser.filter_by_rule_id(alerts, ["100010", "100011"])
    assert {a["rule_id"] for a in filtered} == {"100010", "100011"}
    assert len(filtered) == 2


def test_filter_by_min_level():
    alerts = log_parser.normalize_alerts(log_parser.parse_alerts_file(ALERTS_FIXTURE))
    filtered = log_parser.filter_by_min_level(alerts, 10)
    assert len(filtered) == 2
    assert all(int(a["rule_level"]) >= 10 for a in filtered)


def test_write_csv_roundtrip(tmp_path):
    alerts = log_parser.normalize_alerts(log_parser.parse_alerts_file(ALERTS_FIXTURE))
    out = tmp_path / "out.csv"
    log_parser.write_csv(alerts, out)

    import csv as csv_module
    with out.open(newline="", encoding="utf-8") as f:
        rows = list(csv_module.DictReader(f))
    assert len(rows) == len(alerts)
    assert rows[0].keys() == set(log_parser.FIELDNAMES)


def test_main_end_to_end(tmp_path):
    out = tmp_path / "incident_01.csv"
    rc = log_parser.main([str(ALERTS_FIXTURE), "--rule-id", "100010", "100011", "--out", str(out)])
    assert rc == 0
    assert out.exists()
    content = out.read_text(encoding="utf-8")
    assert "100010" in content
    assert "100011" in content
    assert "5716" not in content.split("\n")[0]  # header row shouldn't contain a rule id
