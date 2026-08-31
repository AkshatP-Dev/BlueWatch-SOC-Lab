from datetime import datetime

import pytest
from conftest import FIXTURES_DIR

import timeline


EVENTS_FIXTURE = FIXTURES_DIR / "sample_timeline_events.csv"


def test_load_events_parses_iso_timestamps():
    events = timeline.load_events(EVENTS_FIXTURE)
    assert len(events) == 5
    assert events[0].timestamp == datetime.fromisoformat("2026-08-29T10:01:02")
    assert events[0].source == "auth.log"


def test_load_events_rejects_missing_columns(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("foo,bar\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="timestamp"):
        timeline.load_events(bad)


def test_load_events_rejects_unparseable_timestamp(tmp_path):
    bad = tmp_path / "bad_ts.csv"
    bad.write_text("timestamp,event\nnot-a-timestamp,something happened\n", encoding="utf-8")
    with pytest.raises(ValueError, match="could not parse timestamp"):
        timeline.load_events(bad)


def test_sort_events_orders_out_of_order_input():
    events = timeline.load_events(EVENTS_FIXTURE)
    shuffled = list(reversed(events))
    sorted_events = timeline.sort_events(shuffled)
    assert [e.timestamp for e in sorted_events] == sorted(e.timestamp for e in events)


@pytest.mark.parametrize(
    "seconds,expected",
    [(5, "+5s"), (0, "+0s"), (65, "+1m05s"), (125, "+2m05s")],
)
def test_format_delta(seconds, expected):
    assert timeline._format_delta(seconds) == expected


def test_render_markdown_timeline_includes_all_events_and_gaps():
    events = timeline.load_events(EVENTS_FIXTURE)
    md = timeline.render_markdown_timeline(events, title="INC-01 timeline")

    assert "# INC-01 timeline" in md
    assert "10:01:02" in md
    assert "10:01:52" in md
    assert "+5s" in md  # 10:01:02 -> 10:01:07
    assert "Total span: 50s, 5 events." in md


def test_render_markdown_timeline_empty():
    md = timeline.render_markdown_timeline([])
    assert "_No events._" in md


def test_main_end_to_end(tmp_path):
    out = tmp_path / "timeline.md"
    rc = timeline.main([str(EVENTS_FIXTURE), "--title", "Test timeline", "--out", str(out)])
    assert rc == 0
    content = out.read_text(encoding="utf-8")
    assert "# Test timeline" in content
