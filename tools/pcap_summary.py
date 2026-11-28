"""Summarize lab packet captures: handshakes, DNS names, and HTTP hosts.

``--flows`` reads a JSONL file and has no extra dependencies. ``--pcap``
uses scapy when it is installed. The script never sends packets.

JSONL objects look like this::

    {"ts": 0, "src": "10.10.10.50", "dst": "10.10.20.10",
     "proto": "TCP", "sport": 51515, "dport": 80, "flags": "S",
     "length": 60, "dns_query": null, "http_host": null}

Use captures from your own lab. A synthetic flow file ships at
``samples/lab-flows.jsonl``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

_FLAG_ORDER = "FSRPAU"
_FLAG_WORDS = {
    "FIN": "F",
    "SYN": "S",
    "RST": "R",
    "PSH": "P",
    "ACK": "A",
    "URG": "U",
}
_PROTOS = ("TCP", "UDP", "ICMP", "OTHER")
_HTTP_HOST = re.compile(br"(?im)^host:\s*([^\s\r\n]+)")


class ScapyMissingError(RuntimeError):
    """Raised when a pcap is requested and scapy is not installed."""


@dataclass(frozen=True)
class PacketRecord:
    """One simplified packet, whether it came from JSONL or a pcap."""

    ts: float
    src: str
    dst: str
    proto: str
    sport: int | None = None
    dport: int | None = None
    flags: str = ""
    length: int = 0
    dns_query: str | None = None
    http_host: str | None = None


@dataclass(frozen=True)
class Summary:
    """Aggregates printed by the CLI."""

    packets: int
    bytes: int
    by_proto: dict[str, int]
    tcp_flags: dict[str, int]
    completed_handshakes: list[str]
    dns_queries: list[str]
    http_hosts: list[str]
    top_sources: list[tuple[str, int]]


def normalize_flags(raw: str) -> str:
    """Return TCP flags as a compact string in header-bit order."""
    if raw.strip() == "":
        return ""
    text = raw.upper().replace("_", "-")
    letters: list[str] = []
    if any(word in text for word in _FLAG_WORDS):
        for part in re.split(r"[-,\s]+", text):
            if part in _FLAG_WORDS:
                letters.append(_FLAG_WORDS[part])
            elif len(part) == 1 and part in _FLAG_ORDER:
                letters.append(part)
    else:
        letters.extend(char for char in text if char in _FLAG_ORDER)
    return "".join(sorted(set(letters), key=_FLAG_ORDER.index))


def _require_ip(value: object, field_name: str, lineno: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"line {lineno}: {field_name} must be an IPv4 address.")
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"line {lineno}: bad {field_name} {value!r}.") from exc
    if not isinstance(parsed, ipaddress.IPv4Address):
        raise ValueError(f"line {lineno}: {field_name} must be IPv4.")
    return str(parsed)


def _optional_port(
    raw: dict[str, object],
    name: str,
    lineno: int,
    required: bool,
) -> int | None:
    if name not in raw or raw[name] is None:
        if required:
            raise ValueError(f"line {lineno}: {name} is required for this protocol.")
        return None
    value = raw[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"line {lineno}: {name} must be an integer port.")
    if value < 1 or value > 65535:
        raise ValueError(f"line {lineno}: {name} is out of range.")
    return value


def _optional_str(raw: dict[str, object], name: str, lineno: int) -> str | None:
    if name not in raw or raw[name] is None:
        return None
    value = raw[name]
    if not isinstance(value, str) or value.strip() == "":
        raise ValueError(f"line {lineno}: {name} must be a non-empty string.")
    return value


def record_from_dict(raw: object, lineno: int) -> PacketRecord:
    """Build a ``PacketRecord`` from one JSON object."""
    if not isinstance(raw, dict):
        raise ValueError(f"line {lineno}: expected a JSON object.")
    proto = raw.get("proto")
    if not isinstance(proto, str) or proto.upper() not in _PROTOS:
        raise ValueError(f"line {lineno}: proto must be one of {', '.join(_PROTOS)}.")
    proto = proto.upper()
    needs_ports = proto in {"TCP", "UDP"}
    flags = raw.get("flags", "")
    if flags is None:
        flags = ""
    if not isinstance(flags, str):
        raise ValueError(f"line {lineno}: flags must be a string.")
    length = raw.get("length", 0)
    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError(f"line {lineno}: length must be a non-negative integer.")
    timestamp = raw.get("ts", 0)
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        raise ValueError(f"line {lineno}: ts must be a number.")
    return PacketRecord(
        ts=float(timestamp),
        src=_require_ip(raw.get("src"), "src", lineno),
        dst=_require_ip(raw.get("dst"), "dst", lineno),
        proto=proto,
        sport=_optional_port(raw, "sport", lineno, needs_ports),
        dport=_optional_port(raw, "dport", lineno, needs_ports),
        flags=normalize_flags(flags) if proto == "TCP" else "",
        length=length,
        dns_query=_optional_str(raw, "dns_query", lineno),
        http_host=_optional_str(raw, "http_host", lineno),
    )


def load_jsonl(path: Path) -> list[PacketRecord]:
    """Load packet records. Blank lines and ``#`` comments are skipped."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Could not read {path}: {exc}") from exc
    records: list[PacketRecord] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#"):
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON.") from exc
        records.append(record_from_dict(payload, lineno))
    return records


def _import_scapy() -> tuple[object, ...]:
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    from scapy.layers.dns import DNS
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.packet import Raw
    from scapy.utils import rdpcap

    return DNS, ICMP, IP, TCP, UDP, Raw, rdpcap


def _http_host(payload: bytes) -> str | None:
    match = _HTTP_HOST.search(payload)
    if match is None:
        return None
    host = match.group(1).decode("ascii", errors="ignore").strip()
    return host or None


def _dns_query(packet: object, dns_layer: object) -> str | None:
    if dns_layer not in packet:  # type: ignore[operator]
        return None
    dns = packet[dns_layer]  # type: ignore[index]
    questions = dns.qd
    if not questions:
        return None
    # scapy 2.6+ stores questions in a list. Older builds exposed one record.
    if isinstance(questions, (list, tuple)):
        question = questions[0]
    else:
        question = questions
    name = question.qname
    if isinstance(name, bytes):
        text = name.decode("ascii", errors="ignore")
    else:
        text = str(name)
    text = text.rstrip(".")
    return text or None


def _from_scapy(
    packet: object,
    dns_layer: object,
    icmp_layer: object,
    ip_layer: object,
    tcp_layer: object,
    udp_layer: object,
    raw_layer: object,
) -> PacketRecord | None:
    if ip_layer not in packet:  # type: ignore[operator]
        return None
    ip = packet[ip_layer]  # type: ignore[index]
    src = str(ip.src)
    dst = str(ip.dst)
    # Ignore non-IPv4 just in case a stack produced an unexpected layer.
    try:
        if not isinstance(ipaddress.ip_address(src), ipaddress.IPv4Address):
            return None
    except ValueError:
        return None
    raw_time = getattr(packet, "time", None)
    timestamp = float(raw_time) if raw_time is not None else 0.0
    sport: int | None = None
    dport: int | None = None
    flags = ""
    proto = "OTHER"
    http_host = None
    if tcp_layer in packet:  # type: ignore[operator]
        tcp = packet[tcp_layer]  # type: ignore[index]
        proto = "TCP"
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        flags = normalize_flags(str(tcp.flags))
        if raw_layer in packet:  # type: ignore[operator]
            http_host = _http_host(bytes(packet[raw_layer].load))  # type: ignore[index]
    elif udp_layer in packet:  # type: ignore[operator]
        udp = packet[udp_layer]  # type: ignore[index]
        proto = "UDP"
        sport = int(udp.sport)
        dport = int(udp.dport)
    elif icmp_layer in packet:  # type: ignore[operator]
        proto = "ICMP"
    return PacketRecord(
        ts=timestamp,
        src=src,
        dst=dst,
        proto=proto,
        sport=sport,
        dport=dport,
        flags=flags,
        length=int(ip.len),
        dns_query=_dns_query(packet, dns_layer),
        http_host=http_host,
    )


def load_pcap(path: Path) -> list[PacketRecord]:
    """Read an Ethernet/IP pcap with scapy. Non-IPv4 frames are skipped."""
    try:
        dns_layer, icmp_layer, ip_layer, tcp_layer, udp_layer, raw_layer, rdpcap = (
            _import_scapy()
        )
    except ImportError as exc:
        raise ScapyMissingError(
            "Reading pcap files needs scapy (pip install scapy). "
            "Use --flows with a JSONL sample if you do not want that dependency."
        ) from exc
    try:
        packets = rdpcap(str(path))
    except OSError as exc:
        raise ValueError(f"Could not read {path}: {exc}") from exc
    records: list[PacketRecord] = []
    for packet in packets:
        record = _from_scapy(
            packet,
            dns_layer,
            icmp_layer,
            ip_layer,
            tcp_layer,
            udp_layer,
            raw_layer,
        )
        if record is not None:
            records.append(record)
    return records


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def completed_handshakes(records: list[PacketRecord]) -> list[str]:
    """Return client->server flows that showed SYN, SYN-ACK, then ACK.

    The completing ACK may also carry PSH or FIN (data can piggy-back on
    the third segment). RST does not complete a handshake.
    """
    saw_syn: set[tuple[str, int, str, int]] = set()
    saw_synack: set[tuple[str, int, str, int]] = set()
    done: list[str] = []
    finished: set[tuple[str, int, str, int]] = set()
    for record in records:
        if record.proto != "TCP" or record.sport is None or record.dport is None:
            continue
        letters = set(record.flags)
        key = (record.src, record.sport, record.dst, record.dport)
        if "S" in letters and "A" not in letters:
            saw_syn.add(key)
            continue
        if "S" in letters and "A" in letters:
            reverse = (record.dst, record.dport, record.src, record.sport)
            saw_synack.add(reverse)
            continue
        if "A" in letters and "S" not in letters and "R" not in letters:
            if key in saw_syn and key in saw_synack and key not in finished:
                finished.add(key)
                done.append(f"{key[0]}:{key[1]} -> {key[2]}:{key[3]}")
    return done


def summarize(records: list[PacketRecord]) -> Summary:
    """Aggregate records into protocol, handshake, DNS, and HTTP totals."""
    proto_counts = Counter(record.proto for record in records)
    flag_counts = Counter(
        record.flags for record in records if record.proto == "TCP" and record.flags
    )
    source_counts = Counter(record.src for record in records)
    top = sorted(source_counts.items(), key=lambda item: (-item[1], item[0]))[:5]
    ordered_flags = dict(
        sorted(flag_counts.items(), key=lambda item: (-item[1], item[0]))
    )
    by_proto = {
        name: proto_counts[name] for name in _PROTOS if proto_counts[name]
    }
    return Summary(
        packets=len(records),
        bytes=sum(record.length for record in records),
        by_proto=by_proto,
        tcp_flags=ordered_flags,
        completed_handshakes=completed_handshakes(records),
        dns_queries=_unique(
            [record.dns_query for record in records if record.dns_query]
        ),
        http_hosts=_unique(
            [record.http_host for record in records if record.http_host]
        ),
        top_sources=top,
    )


def summary_to_dict(summary: Summary) -> dict[str, object]:
    """Return a JSON-ready view of ``summary``."""
    return {
        "packets": summary.packets,
        "bytes": summary.bytes,
        "protocols": summary.by_proto,
        "tcp_flags": summary.tcp_flags,
        "completed_handshakes": summary.completed_handshakes,
        "dns_queries": summary.dns_queries,
        "http_hosts": summary.http_hosts,
        "top_sources": [
            {"ip": address, "packets": count} for address, count in summary.top_sources
        ],
    }


def format_summary(summary: Summary) -> str:
    """Render the text report."""
    proto = " ".join(f"{name}={count}" for name, count in summary.by_proto.items())
    flags = " ".join(f"{name}={count}" for name, count in summary.tcp_flags.items())
    lines = [
        "pcap summary",
        f"packets: {summary.packets}",
        f"bytes: {summary.bytes}",
        f"protocols: {proto or '(none)'}",
        f"tcp_flags: {flags or '(none)'}",
        f"completed_handshakes: {len(summary.completed_handshakes)}",
    ]
    shown = summary.completed_handshakes[:20]
    for handshake in shown:
        lines.append(f"  {handshake}")
    hidden = len(summary.completed_handshakes) - len(shown)
    if hidden:
        lines.append(f"  ... {hidden} more")
    lines.append("dns_queries:")
    if summary.dns_queries:
        lines.extend(f"  {name}" for name in summary.dns_queries)
    else:
        lines.append("  (none)")
    lines.append("http_hosts:")
    if summary.http_hosts:
        lines.extend(f"  {host}" for host in summary.http_hosts)
    else:
        lines.append("  (none)")
    lines.append("top_sources:")
    if summary.top_sources:
        for address, count in summary.top_sources:
            lines.append(f"  {address}  {count}")
    else:
        lines.append("  (none)")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Return the CLI parser."""
    parser = argparse.ArgumentParser(
        prog="pcap_summary.py",
        description=(
            "Summarize a lab capture: protocol mix, TCP handshakes, "
            "DNS names, and HTTP Host headers."
        ),
        epilog=(
            "examples:\n"
            "  python tools/pcap_summary.py --flows samples/lab-flows.jsonl\n"
            "  python tools/pcap_summary.py --pcap captures/lab.pcap\n"
            "\n"
            "scapy is optional and only required for --pcap. "
            "See docs/ethical-use.md.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--flows", type=Path, help="JSONL packet records.")
    parser.add_argument("--pcap", type=Path, help="pcap file. Requires scapy.")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print JSON instead of the text report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Load flows and/or a pcap and print the summary."""
    args = build_parser().parse_args(argv)
    if args.flows is None and args.pcap is None:
        print("error: pass --flows, --pcap, or both.", file=sys.stderr)
        return 2
    records: list[PacketRecord] = []
    try:
        if args.flows is not None:
            records.extend(load_jsonl(args.flows))
        if args.pcap is not None:
            records.extend(load_pcap(args.pcap))
    except (ValueError, ScapyMissingError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    summary = summarize(records)
    if args.as_json:
        print(json.dumps(summary_to_dict(summary), indent=2))
    else:
        print(format_summary(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
