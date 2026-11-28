"""Keep committed samples and the switch example on lab or documentation ranges."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from tools.port_scanner import LAB_NETWORKS, RFC1918_NETWORKS

ROOT = Path(__file__).resolve().parents[1]
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOCS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
_MASKS = {
    ipaddress.ip_address("255.255.255.0"),
    ipaddress.ip_address("0.0.0.255"),
}


def _addresses(path: Path) -> list[ipaddress.IPv4Address]:
    found: list[ipaddress.IPv4Address] = []
    for match in _IP.finditer(path.read_text(encoding="utf-8")):
        try:
            parsed = ipaddress.ip_address(match.group())
        except ValueError:
            continue
        if isinstance(parsed, ipaddress.IPv4Address):
            found.append(parsed)
    return found


def test_samples_and_docs_use_private_or_documentation_addresses() -> None:
    allowed = (*RFC1918_NETWORKS, *_DOCS, _LOOPBACK)
    paths = [
        ROOT / "README.md",
        ROOT / "samples" / "auth.log",
        ROOT / "samples" / "lab-flows.jsonl",
    ]
    paths.extend(sorted((ROOT / "docs").glob("*.md")))
    for path in paths:
        for address in _addresses(path):
            assert any(address in net for net in allowed), (path.name, address)


def test_switch_example_stays_inside_the_lab_subnets() -> None:
    for address in _addresses(ROOT / "configs" / "lab-switch.cfg"):
        if address in _MASKS:
            continue
        assert any(address in net for net in LAB_NETWORKS), address
