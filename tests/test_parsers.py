from datetime import timezone

from bruteforce_detector.parsers import parse_line

SSH_FAILED = (
    "Feb 19 10:01:01 server sshd[111]: Failed password for invalid user admin "
    "from 192.168.1.10 port 51422 ssh2"
)
SSH_FAILED_VALID_USER = (
    "Feb 19 10:01:05 server sshd[112]: Failed password for root from 192.168.1.11 port 51424 ssh2"
)
SSH_ACCEPTED = (
    "Feb 19 10:05:00 server sshd[120]: Accepted password for alice "
    "from 192.168.1.50 port 51500 ssh2"
)


def test_parse_ssh_failed_invalid_user():
    ev = parse_line(SSH_FAILED, log_type="ssh", year=2026, tz=timezone.utc)
    assert ev is not None
    assert ev.ip == "192.168.1.10"
    assert ev.username == "admin"
    assert ev.ts.year == 2026


def test_parse_ssh_failed_valid_user():
    ev = parse_line(SSH_FAILED_VALID_USER, log_type="ssh", year=2026, tz=timezone.utc)
    assert ev is not None
    assert ev.username == "root"


def test_ssh_successful_login_is_ignored():
    assert parse_line(SSH_ACCEPTED, log_type="ssh", year=2026, tz=timezone.utc) is None


def test_parse_apache_failed_login():
    line = '203.0.113.7 - admin [19/Feb/2026:10:00:07 +0000] "POST /login HTTP/1.1" 401 512'
    ev = parse_line(line, log_type="apache", year=2026, tz=timezone.utc)
    assert ev is not None
    assert ev.ip == "203.0.113.7"
    assert ev.username == "admin"
    assert ev.ts.isoformat() == "2026-02-19T10:00:07+00:00"


def test_apache_successful_request_is_ignored():
    line = '203.0.113.7 - - [19/Feb/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1024'
    assert parse_line(line, log_type="apache", year=2026, tz=timezone.utc) is None


def test_garbage_line_is_ignored():
    assert parse_line("not a log line", log_type="apache", year=2026, tz=timezone.utc) is None
