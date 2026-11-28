"""Parser tests against inline lines and the synthetic auth.log sample."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.log_parser import (
    analysis_to_dict,
    format_report,
    main,
    parse_auth_log,
    parse_line,
    summarize,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "samples" / "auth.log"

_INLINE = "\n".join(
    [
        "# comment",
        (
            "Nov 28 09:00:01 ubuntu-dmz sshd[10]: Failed password for "
            "invalid user admin from 10.10.30.10 port 51002 ssh2"
        ),
        (
            "Nov 28 09:00:02 ubuntu-dmz sshd[11]: Invalid user oracle "
            "from 10.10.30.10 port 51003"
        ),
        (
            "Nov 28 09:00:03 ubuntu-dmz sshd[12]: pam_unix(sshd:auth): "
            "authentication failure; logname= uid=0 euid=0 tty=ssh "
            "ruser= rhost=10.10.30.10 user=root"
        ),
        (
            "Nov  8 09:00:04 ubuntu-dmz sshd[13]: Failed password for "
            "root from 10.10.10.50 port 22 ssh2"
        ),
        (
            "2026-11-28T09:00:05+00:00 ubuntu-dmz sshd[14]: Accepted "
            "publickey for labuser from 10.10.10.50 port 51010 ssh2"
        ),
        (
            "Nov 28 09:00:06 ubuntu-dmz sshd[15]: Failed password for "
            "root from 999.1.1.1 port 51011 ssh2"
        ),
        (
            "Nov 28 09:00:07 ubuntu-dmz CRON[16]: pam_unix(cron:session): "
            "session opened for user root"
        ),
    ]
)


def test_inline_log_counts_failures_once_per_matching_line() -> None:
    events = parse_auth_log(_INLINE)
    analysis = summarize(events, threshold=5)
    assert analysis.failure_lines == 4
    assert len(analysis.accepted) == 1
    assert analysis.accepted[0].user == "labuser"
    by_ip = {source.source_ip: source for source in analysis.sources}
    assert by_ip["10.10.30.10"].failures == 3
    assert by_ip["10.10.30.10"].usernames == ["admin", "oracle", "root"]
    assert by_ip["10.10.30.10"].flagged is False
    assert by_ip["10.10.10.50"].failures == 1
    assert by_ip["10.10.10.50"].first_seen.startswith("Nov")


def test_threshold_flags_source() -> None:
    events = parse_auth_log(_INLINE)
    analysis = summarize(events, threshold=3)
    by_ip = {source.source_ip: source for source in analysis.sources}
    assert by_ip["10.10.30.10"].flagged is True
    report = format_report(analysis, "inline")
    assert "flag=yes" in report
    assert "password-guessing pattern" in report


def test_bad_address_is_ignored() -> None:
    line = (
        "Nov 28 09:00:06 ubuntu-dmz sshd[15]: Failed password for root "
        "from 999.1.1.1 port 51011 ssh2"
    )
    assert parse_line(line) is None


def test_sample_log_matches_the_lab_story() -> None:
    analysis = summarize(parse_auth_log(SAMPLE.read_text(encoding="utf-8")), 5)
    payload = analysis_to_dict(analysis)
    assert payload["failure_lines"] == 17
    assert payload["flagged_sources"] == 2
    rows = payload["sources"]
    assert isinstance(rows, list)
    sources = {row["source_ip"]: row for row in rows}
    kali = sources["10.10.30.10"]
    assert kali["failures"] == 10
    assert kali["flagged"] is True
    assert kali["usernames"] == ["admin", "guest", "oracle", "pi", "root", "test"]
    assert kali["first_seen"] == "Nov 28 09:14:01"
    assert kali["last_seen"] == "Nov 28 09:14:19"
    fictional = sources["203.0.113.50"]
    assert fictional["failures"] == 6
    assert fictional["flagged"] is True
    assert fictional["usernames"] == ["root", "ubuntu"]
    admin = sources["10.10.10.50"]
    assert admin["failures"] == 1
    assert admin["flagged"] is False
    accepted = payload["accepted_logins"]
    assert accepted == [
        {
            "timestamp": "Nov 28 09:15:20",
            "host": "ubuntu-dmz",
            "user": "labuser",
            "source_ip": "10.10.10.50",
        }
    ]


def test_sample_cli_exits_one_when_flagged(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([str(SAMPLE), "--threshold", "5"])
    assert code == 1
    report = capsys.readouterr().out
    assert "failure_lines: 17" in report
    assert "flagged_sources: 2" in report
    assert "10.10.30.10  failures=10  flag=yes" in report


def test_sample_json_cli() -> None:
    code = main([str(SAMPLE), "--json", "--threshold", "100"])
    assert code == 0


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([str(SAMPLE), "--json", "--threshold", "5"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["failure_lines"] == 17


def test_missing_file_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["samples/does-not-exist.log"])
    assert code == 2
    assert "not found" in capsys.readouterr().err


def test_threshold_must_be_positive(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([str(SAMPLE), "--threshold", "0"])
    assert code == 2
    assert "threshold" in capsys.readouterr().err
