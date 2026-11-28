"""TCP connect scanner for this lab, or for other private labs you own.

The default allowlist is loopback plus the four lab subnets documented
in the README (10.10.10.0/24, 10.10.20.0/24, 10.10.30.0/24,
10.10.40.0/24). ``--include-rfc1918`` also permits the rest of RFC 1918
when the operator's own lab uses different private addresses.

Public addresses, documentation ranges, link-local, multicast, and
hostnames are refused. The tool scans one host and at most 1024 ports.
Passing the allowlist is not legal permission: ``--authorized`` means
the operator confirms they own the target or have written approval.
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

MAX_PORTS = 1024
MAX_WORKERS = 100
DEFAULT_TIMEOUT = 0.5
DEFAULT_WORKERS = 20

LAB_NETWORKS = (
    ipaddress.ip_network("10.10.10.0/24"),
    ipaddress.ip_network("10.10.20.0/24"),
    ipaddress.ip_network("10.10.30.0/24"),
    ipaddress.ip_network("10.10.40.0/24"),
)

RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

_REFUSED = {errno.ECONNREFUSED}
_WINDOWS_REFUSED = getattr(errno, "WSAECONNREFUSED", None)
if _WINDOWS_REFUSED is not None:
    _REFUSED.add(_WINDOWS_REFUSED)


class PolicyError(Exception):
    """The target is outside the allowlist or was not authorized."""


@dataclass(frozen=True)
class PortResult:
    """Outcome of one TCP connect attempt."""

    port: int
    state: str


def is_authorized_target(host: str, *, include_rfc1918: bool = False) -> bool:
    """Return True when ``host`` is an IPv4 address this tool may connect to."""
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return False
    if not isinstance(parsed, ipaddress.IPv4Address):
        return False
    if parsed.is_loopback:
        return True
    if (
        parsed.is_multicast
        or parsed.is_unspecified
        or parsed.is_link_local
        or parsed.is_reserved
    ):
        return False
    if any(parsed in net for net in LAB_NETWORKS):
        return True
    if include_rfc1918 and any(parsed in net for net in RFC1918_NETWORKS):
        return True
    return False


def assert_authorized(host: str, *, include_rfc1918: bool = False) -> None:
    """Raise ``PolicyError`` when ``host`` must not be scanned."""
    if is_authorized_target(host, include_rfc1918=include_rfc1918):
        return
    scope = "the four lab subnets and loopback"
    if include_rfc1918:
        scope = "RFC 1918 and loopback"
    raise PolicyError(
        f"Refusing {host}. Allowed targets are {scope}. "
        "Hostnames are rejected so this tool cannot follow DNS. "
        "Scan only hosts you own or have written permission to test."
    )


def parse_ports(spec: str) -> list[int]:
    """Parse ``22,80,100-102`` into a de-duplicated list, preserving order."""
    if spec.strip() == "":
        raise ValueError("Port list is empty.")
    ports: list[int] = []
    seen: set[int] = set()
    for part in spec.split(","):
        piece = part.strip()
        if piece == "":
            raise ValueError("Port list has an empty entry.")
        if "-" in piece:
            left, right = piece.split("-", 1)
            try:
                start = int(left)
                end = int(right)
            except ValueError as exc:
                raise ValueError(f"Invalid port range: {piece}") from exc
            if start > end:
                raise ValueError(f"Invalid port range: {piece}")
            values = range(start, end + 1)
        else:
            try:
                values = (int(piece),)
            except ValueError as exc:
                raise ValueError(f"Invalid port: {piece}") from exc
        for port in values:
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of range: {port}")
            if port not in seen:
                seen.add(port)
                ports.append(port)
    if len(ports) > MAX_PORTS:
        raise ValueError(
            f"Refusing to scan {len(ports)} ports. The limit is {MAX_PORTS} "
            "ports on one host per run."
        )
    return ports


def state_from_errno(code: int | None) -> str:
    """Map a ``connect_ex`` result to open, closed, or filtered."""
    if code == 0:
        return "open"
    if code in _REFUSED:
        return "closed"
    return "filtered"


def scan_port(
    host: str,
    port: int,
    timeout: float,
    *,
    include_rfc1918: bool = False,
) -> PortResult:
    """Connect to one TCP port. The allowlist is checked before any socket."""
    assert_authorized(host, include_rfc1918=include_rfc1918)
    if port < 1 or port > 65535:
        raise ValueError(f"Port out of range: {port}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        code = sock.connect_ex((host, port))
    except (socket.timeout, OSError):
        state = "filtered"
    else:
        state = state_from_errno(code)
    finally:
        sock.close()
    return PortResult(port=port, state=state)


def scan_ports(
    host: str,
    ports: list[int],
    timeout: float,
    workers: int,
    *,
    include_rfc1918: bool = False,
) -> list[PortResult]:
    """Scan ``ports`` on one host with a small thread pool."""
    assert_authorized(host, include_rfc1918=include_rfc1918)
    if not 0 < timeout <= 5:
        raise ValueError("Timeout must be greater than 0 and at most 5 seconds.")
    if workers < 1 or workers > MAX_WORKERS:
        raise ValueError(f"Workers must be from 1 to {MAX_WORKERS}.")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"Refusing to scan more than {MAX_PORTS} ports.")

    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                scan_port,
                host,
                port,
                timeout,
                include_rfc1918=include_rfc1918,
            ): port
            for port in ports
        }
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda item: item.port)
    return results


def build_parser() -> argparse.ArgumentParser:
    """Return the CLI parser."""
    parser = argparse.ArgumentParser(
        prog="port_scanner.py",
        description=(
            "Threaded TCP connect scanner for authorized lab hosts. "
            "Default targets: loopback and 10.10.10.0/24, 10.10.20.0/24, "
            "10.10.30.0/24, 10.10.40.0/24."
        ),
        epilog=(
            "examples:\n"
            "  python tools/port_scanner.py --authorized "
            "--target 10.10.20.10 --ports 22,80,443\n"
            "\n"
            "This tool opens TCP connections. Use it only on hosts you own "
            "or have written permission to test. See docs/ethical-use.md.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you own this host or have written permission to test it.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="IPv4 address. Hostnames are refused.",
    )
    parser.add_argument(
        "--ports",
        required=True,
        help="Ports as a list and ranges, for example 22,80,443 or 20-25.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-port timeout in seconds (default {DEFAULT_TIMEOUT}, max 5).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Threads (default {DEFAULT_WORKERS}, max {MAX_WORKERS}).",
    )
    parser.add_argument(
        "--include-rfc1918",
        action="store_true",
        help=(
            "Also allow other RFC 1918 addresses for a private lab you own. "
            "This does not permit public addresses."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the scanner. Returns 0 on completion and 2 on refusal or bad input."""
    args = build_parser().parse_args(argv)
    if not args.authorized:
        print(
            "Refusing to scan without --authorized.",
            file=sys.stderr,
        )
        print(
            "That flag records that you own the target or have written "
            "permission. Read docs/ethical-use.md.",
            file=sys.stderr,
        )
        return 2
    try:
        ports = parse_ports(args.ports)
        results = scan_ports(
            args.target,
            ports,
            args.timeout,
            args.workers,
            include_rfc1918=args.include_rfc1918,
        )
    except (PolicyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(
        f"# authorized connect scan of {args.target} "
        f"({len(results)} ports). Lab use only.",
        file=sys.stderr,
    )
    open_count = 0
    for row in results:
        print(f"{row.port}/tcp {row.state}")
        if row.state == "open":
            open_count += 1
    print(f"# target={args.target} open={open_count} scanned={len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
