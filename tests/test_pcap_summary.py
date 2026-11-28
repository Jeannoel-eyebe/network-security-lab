"""Summary tests for JSONL flows and, when installed, scapy pcaps."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools import pcap_summary
from tools.pcap_summary import (
    PacketRecord,
    ScapyMissingError,
    completed_handshakes,
    load_jsonl,
    main,
    normalize_flags,
    summarize,
)

ROOT = Path(__file__).resolve().parents[1]
FLOWS = ROOT / "samples" / "lab-flows.jsonl"


def test_normalize_flags() -> None:
    assert normalize_flags("S") == "S"
    assert normalize_flags("SA") == "SA"
    assert normalize_flags("SYN-ACK") == "SA"
    assert normalize_flags("psh-ack") == "PA"
    assert normalize_flags("") == ""


def test_sample_flows_tell_the_lab_story() -> None:
    summary = summarize(load_jsonl(FLOWS))
    assert summary.packets == 8
    assert summary.bytes == 588
    assert summary.by_proto == {"TCP": 5, "UDP": 2, "ICMP": 1}
    assert summary.tcp_flags["S"] == 2
    assert summary.completed_handshakes == ["10.10.10.50:51515 -> 10.10.20.10:80"]
    assert summary.dns_queries == ["lab.example"]
    assert summary.http_hosts == ["lab.example"]
    assert summary.top_sources[0] == ("10.10.10.50", 5)


def test_cli_prints_summary(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--flows", str(FLOWS)])
    assert code == 0
    output = capsys.readouterr().out
    assert "completed_handshakes: 1" in output
    assert "lab.example" in output
    assert "packets: 8" in output


def test_cli_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--flows", str(FLOWS), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["packets"] == 8
    assert payload["dns_queries"] == ["lab.example"]


def test_requires_an_input(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([])
    assert code == 2
    assert "flows" in capsys.readouterr().err


def test_bad_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text('{"src": "10.10.10.50"}\n', encoding="utf-8")
    with pytest.raises(ValueError):
        load_jsonl(path)


def test_data_on_third_segment_still_completes_handshake() -> None:
    records = [
        PacketRecord(0, "10.10.10.50", "10.10.20.10", "TCP", 51515, 80, "S"),
        PacketRecord(1, "10.10.20.10", "10.10.10.50", "TCP", 80, 51515, "SA"),
        PacketRecord(
            2,
            "10.10.10.50",
            "10.10.20.10",
            "TCP",
            51515,
            80,
            "PA",
            http_host="lab.example",
        ),
    ]
    assert completed_handshakes(records) == ["10.10.10.50:51515 -> 10.10.20.10:80"]


def test_rst_does_not_complete_handshake() -> None:
    records = [
        PacketRecord(0, "10.10.30.10", "10.10.20.10", "TCP", 52000, 22, "S"),
        PacketRecord(1, "10.10.20.10", "10.10.30.10", "TCP", 22, 52000, "RA"),
    ]
    assert completed_handshakes(records) == []


def test_missing_scapy_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> tuple[object, ...]:
        raise ImportError("scapy absent")

    monkeypatch.setattr(pcap_summary, "_import_scapy", boom)
    with pytest.raises(ScapyMissingError):
        pcap_summary.load_pcap(Path("missing.pcap"))


def test_pcap_round_trip(tmp_path: Path) -> None:
    pytest.importorskip("scapy")
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.utils import wrpcap

    syn = IP(src="10.10.10.50", dst="10.10.20.10") / TCP(
        sport=51515, dport=80, flags="S"
    )
    synack = IP(src="10.10.20.10", dst="10.10.10.50") / TCP(
        sport=80, dport=51515, flags="SA"
    )
    ack = IP(src="10.10.10.50", dst="10.10.20.10") / TCP(
        sport=51515, dport=80, flags="A"
    )
    http = IP(src="10.10.10.50", dst="10.10.20.10") / TCP(
        sport=51515, dport=80, flags="PA"
    ) / b"GET / HTTP/1.1\r\nHost: lab.example\r\n\r\n"
    dns = (
        IP(src="10.10.10.50", dst="10.10.10.1")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="lab.example"))
    )
    path = tmp_path / "lab.pcap"
    wrpcap(str(path), [syn, synack, ack, http, dns])
    summary = summarize(pcap_summary.load_pcap(path))
    assert summary.completed_handshakes == ["10.10.10.50:51515 -> 10.10.20.10:80"]
    assert summary.dns_queries == ["lab.example"]
    assert summary.http_hosts == ["lab.example"]
    assert summary.by_proto["TCP"] == 4
    assert summary.by_proto["UDP"] == 1
