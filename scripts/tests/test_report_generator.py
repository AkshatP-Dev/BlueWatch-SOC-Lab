import pytest
from conftest import FIXTURES_DIR

import report_generator


INCIDENT_1 = FIXTURES_DIR / "sample_incident_1.yaml"
INCIDENT_2 = FIXTURES_DIR / "sample_incident_2.yaml"


def test_load_incident_data_reads_required_fields():
    data = report_generator.load_incident_data(INCIDENT_1)
    assert data["incident_id"] == "TEST-01"
    assert data["severity"] == "High"
    assert data["detection_rule_ids"] == [100010, 100011]


def test_load_incident_data_rejects_missing_required_field(tmp_path):
    incomplete = tmp_path / "incomplete.yaml"
    incomplete.write_text("incident_id: X-01\ntitle: Missing fields\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required field"):
        report_generator.load_incident_data(incomplete)


def test_render_report_fills_template_and_lists():
    data = report_generator.load_incident_data(INCIDENT_1)
    report = report_generator.render_report(data)
    assert "# Incident Report: TEST-01 — Fixture brute-force incident" in report
    assert "100010, 100011" in report
    assert "_TODO — REQUIRES LOCAL VERIFICATION_" in report  # unset optional fields stay honest placeholders


def test_render_report_uses_provided_summary_not_placeholder():
    data = report_generator.load_incident_data(INCIDENT_1)
    report = report_generator.render_report(data)
    assert "Synthetic fixture used only to test report_generator.py." in report


def test_compute_stats_across_fixtures():
    stats = report_generator.compute_stats(FIXTURES_DIR)
    assert stats["total_incidents"] == 2
    assert stats["by_severity"] == {"High": 1, "Low": 1}
    assert stats["by_classification"] == {"True Positive": 1, "False Positive": 1}
    assert stats["by_detection_rule"]["100010"] == 2
    assert stats["by_detection_rule"]["100011"] == 1


def test_compute_stats_empty_dir_is_honest_not_fabricated(tmp_path):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    stats = report_generator.compute_stats(empty_dir)
    assert stats == {
        "total_incidents": 0,
        "by_severity": {},
        "by_classification": {},
        "by_detection_rule": {},
    }


def test_compute_stats_missing_dir_is_honest_not_fabricated(tmp_path):
    missing = tmp_path / "does_not_exist"
    stats = report_generator.compute_stats(missing)
    assert stats["total_incidents"] == 0


def test_render_stats_markdown_no_data_message():
    stats = report_generator.compute_stats("/does/not/exist")
    md = report_generator.render_stats_markdown(stats)
    assert "_No data yet._" in md


def test_main_render_report_end_to_end(tmp_path):
    out = tmp_path / "report.md"
    rc = report_generator.main([str(INCIDENT_1), "--out", str(out)])
    assert rc == 0
    assert "TEST-01" in out.read_text(encoding="utf-8")


def test_main_stats_end_to_end(tmp_path):
    out = tmp_path / "summary.md"
    rc = report_generator.main(["--stats", str(FIXTURES_DIR), "--out", str(out)])
    assert rc == 0
    content = out.read_text(encoding="utf-8")
    assert "Total incidents documented:** 2" in content
