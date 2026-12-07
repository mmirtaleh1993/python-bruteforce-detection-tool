from datetime import datetime, timedelta, timezone

from bruteforce_detector.detector import SlidingWindowDetector
from bruteforce_detector.parsers import Event

START = datetime(2026, 2, 19, 10, 0, tzinfo=timezone.utc)


def make_event(seconds: int, ip: str = "10.0.0.1", user: str = "admin") -> Event:
    return Event(ts=START + timedelta(seconds=seconds), ip=ip, username=user, source="ssh", raw="")


def test_no_finding_below_threshold():
    det = SlidingWindowDetector(threshold=3, window_minutes=5)
    assert det.ingest(make_event(0)) is None
    assert det.ingest(make_event(10)) is None


def test_finding_when_threshold_reached():
    det = SlidingWindowDetector(threshold=3, window_minutes=5)
    det.ingest(make_event(0, user="admin"))
    det.ingest(make_event(10, user="root"))
    finding = det.ingest(make_event(20, user="test"))
    assert finding is not None
    assert finding.attempts == 3
    assert finding.risk == "Medium"
    assert finding.usernames == ["admin", "root", "test"]


def test_old_events_fall_out_of_window():
    det = SlidingWindowDetector(threshold=3, window_minutes=1)
    det.ingest(make_event(0))
    det.ingest(make_event(10))
    # 2 minutes later: the first two attempts are outside the 1-minute window.
    assert det.ingest(make_event(130)) is None


def test_ips_are_counted_separately():
    det = SlidingWindowDetector(threshold=2, window_minutes=5)
    det.ingest(make_event(0, ip="10.0.0.1"))
    assert det.ingest(make_event(5, ip="10.0.0.2")) is None


def test_high_risk_at_double_threshold():
    det = SlidingWindowDetector(threshold=2, window_minutes=5)
    for i in range(3):
        det.ingest(make_event(i))
    finding = det.ingest(make_event(4))
    assert finding is not None
    assert finding.risk == "High"
