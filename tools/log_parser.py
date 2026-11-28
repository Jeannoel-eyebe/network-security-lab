"""Flag repeated SSH authentication failures in an auth.log-style file.

The parser counts failed-password, invalid-user, and sshd PAM failure
lines. It does not contact any host. Feed it a lab log or the synthetic
sample in ``samples/auth.log``.

Exit status is 1 when any source is at or above the threshold, 0 when
the file was parsed and nothing was flagged, and 2 on usage errors.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

_TS = (
    r"(?P<ts>"
    r"\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?"
    r")"
)
_HEAD = r"^" + _TS + r"\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
_IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
_PORT = r"port\s+(?P<port>\d+)"

_FAILED = re.compile(
    _HEAD
    + r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+)\s+"
    + r"from "
    + _IP
    + r"\s+"
    + _PORT
)
_ACCEPTED = re.compile(
    _HEAD + r"Accepted \S+ for (?P<user>\S+)\s+from " + _IP + r"\s+" + _PORT
)
_INVALID = re.compile(
    _HEAD + r"Invalid user (?P<user>\S+)\s+from " + _IP + r"\s+" + _PORT
)
_PAM = re.compile(
    _HEAD
    + r".*authentication failure;.*rhost="
    + _IP
    + r"(?:\s+user=(?P<user>\S+))?"
)


@dataclass(frozen=True)
class AuthEvent:
    """One parsed SSH authentication line."""

    timestamp: str
    host: str
    user: str
    source_ip: str
    port: int | None
    kind: str
    invalid_user: bool = False


@dataclass(frozen=True)
class SourceSummary:
    """Failure totals for one source address."""

    source_ip: str
    failures: int
    usernames: list[str]
    flagged: bool
    first_seen: str
    last_seen: str


@dataclass
class Analysis:
    """Result of summarizing a log."""

    threshold: int
    failure_lines: int
    accepted: list[AuthEvent] = field(default_factory=list)
    sources: list[SourceSummary] = field(default_factory=list)

    @property
    def flagged_sources(self) -> int:
        return sum(1 for source in self.sources if source.flagged)


def _ipv4(value: str) -> str | None:
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return None
    if not isinstance(parsed, ipaddress.IPv4Address):
        return None
    return str(parsed)


def _port(value: str | None) -> int | None:
    if value is None or not value.isdigit():
        return None
    port = int(value)
    if 1 <= port <= 65535:
        return port
    return None


def _from_match(
    match: re.Match[str],
    *,
    kind: str,
    invalid_user: bool,
    port_required: bool,
) -> AuthEvent | None:
    source = _ipv4(match.group("ip"))
    if source is None:
        return None
    port = _port(match.groupdict().get("port"))
    if port_required and port is None:
        return None
    user = match.groupdict().get("user") or "unknown"
    return AuthEvent(
        timestamp=match.group("ts"),
        host=match.group("host"),
        user=user,
        source_ip=source,
        port=port,
        kind=kind,
        invalid_user=invalid_user,
    )


def parse_line(line: str) -> AuthEvent | None:
    """Parse one log line. Unrelated lines and bad addresses return None."""
    if line.strip() == "" or line.lstrip().startswith("#"):
        return None
    failed = _FAILED.search(line)
    if failed is not None:
        return _from_match(
            failed,
            kind="failed",
            invalid_user=failed.group("invalid") is not None,
            port_required=True,
        )
    accepted = _ACCEPTED.search(line)
    if accepted is not None:
        return _from_match(
            accepted,
            kind="accepted",
            invalid_user=False,
            port_required=True,
        )
    invalid = _INVALID.search(line)
    if invalid is not None:
        return _from_match(
            invalid,
            kind="failed",
            invalid_user=True,
            port_required=True,
        )
    pam = _PAM.search(line)
    if pam is not None:
        return _from_match(
            pam,
            kind="failed",
            invalid_user=False,
            port_required=False,
        )
    return None


def parse_auth_log(text: str) -> list[AuthEvent]:
    """Parse a whole log file, preserving order."""
    return [
        event
        for line in text.splitlines()
        if (event := parse_line(line)) is not None
    ]


def summarize(events: list[AuthEvent], threshold: int) -> Analysis:
    """Group failed lines by source IP and flag sources at ``threshold``."""
    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")
    grouped: dict[str, list[AuthEvent]] = {}
    accepted: list[AuthEvent] = []
    failures = 0
    for event in events:
        if event.kind == "accepted":
            accepted.append(event)
            continue
        if event.kind != "failed":
            continue
        failures += 1
        grouped.setdefault(event.source_ip, []).append(event)

    sources: list[SourceSummary] = []
    for source_ip, rows in grouped.items():
        users = sorted({row.user for row in rows})
        sources.append(
            SourceSummary(
                source_ip=source_ip,
                failures=len(rows),
                usernames=users,
                flagged=len(rows) >= threshold,
                first_seen=rows[0].timestamp,
                last_seen=rows[-1].timestamp,
            )
        )
    sources.sort(key=lambda item: (-item.failures, item.source_ip))
    return Analysis(
        threshold=threshold,
        failure_lines=failures,
        accepted=accepted,
        sources=sources,
    )


def analysis_to_dict(analysis: Analysis) -> dict[str, object]:
    """Return a JSON-ready view of ``analysis``."""
    return {
        "threshold": analysis.threshold,
        "failure_lines": analysis.failure_lines,
        "accepted_logins": [
            {
                "timestamp": event.timestamp,
                "host": event.host,
                "user": event.user,
                "source_ip": event.source_ip,
            }
            for event in analysis.accepted
        ],
        "flagged_sources": analysis.flagged_sources,
        "sources": [
            {
                "source_ip": source.source_ip,
                "failures": source.failures,
                "flagged": source.flagged,
                "usernames": source.usernames,
                "first_seen": source.first_seen,
                "last_seen": source.last_seen,
            }
            for source in analysis.sources
        ],
    }


def format_report(analysis: Analysis, source_name: str) -> str:
    """Render a stable text report. Flagged means the threshold was met."""
    lines = [
        "SSH failed-login report",
        f"file: {source_name}",
        f"threshold: {analysis.threshold}",
        f"failure_lines: {analysis.failure_lines}",
        f"accepted_logins: {len(analysis.accepted)}",
        f"flagged_sources: {analysis.flagged_sources}",
        "",
    ]
    if not analysis.sources:
        lines.append("sources: none")
    else:
        lines.append("sources:")
        for source in analysis.sources:
            flag = "yes" if source.flagged else "no"
            users = ", ".join(source.usernames)
            lines.append(
                f"{source.source_ip}  failures={source.failures}  "
                f"flag={flag}  first={source.first_seen}  "
                f"last={source.last_seen}  users={users}"
            )
    lines.append("")
    lines.append("accepted:")
    if not analysis.accepted:
        lines.append("(none)")
    else:
        for event in analysis.accepted:
            lines.append(
                f"{event.timestamp}  user={event.user}  "
                f"source={event.source_ip}  host={event.host}"
            )
    lines.append("")
    if analysis.flagged_sources:
        lines.append(
            "note: flag=yes means failure lines from that source met the "
            "threshold (a password-guessing pattern). Confirm the activity "
            "before treating it as an incident."
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Return the CLI parser."""
    parser = argparse.ArgumentParser(
        prog="log_parser.py",
        description=(
            "Summarize failed SSH logins in an auth.log-style file and "
            "flag sources that reach a threshold."
        ),
        epilog=(
            "examples:\n"
            "  python tools/log_parser.py samples/auth.log\n"
            "  python tools/log_parser.py samples/auth.log --json --threshold 5\n"
            "\n"
            "The sample log is synthetic. See docs/ethical-use.md.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("logfile", type=Path, help="Path to an auth.log-style file.")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Flag a source at this many failure lines (default 5).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print JSON instead of the text report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse a log and print the report."""
    args = build_parser().parse_args(argv)
    if args.threshold < 1:
        print("error: threshold must be at least 1.", file=sys.stderr)
        return 2
    if not args.logfile.is_file():
        print(f"error: file not found: {args.logfile}", file=sys.stderr)
        return 2
    try:
        text = args.logfile.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    analysis = summarize(parse_auth_log(text), args.threshold)
    if args.as_json:
        print(json.dumps(analysis_to_dict(analysis), indent=2))
    else:
        print(format_report(analysis, str(args.logfile)))
    if analysis.flagged_sources:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
