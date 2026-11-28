"""Allowlist and connect-scan tests. Live sockets stay on loopback."""

from __future__ import annotations

import socket

import pytest

from tools.port_scanner import (
    PolicyError,
    is_authorized_target,
    main,
    parse_ports,
    scan_port,
    scan_ports,
    state_from_errno,
)


@pytest.mark.parametrize(
    "host",
    [
        "10.10.10.50",
        "10.10.20.10",
        "10.10.30.10",
        "10.10.40.10",
        "10.10.10.1",
        "127.0.0.1",
        "127.0.0.2",
    ],
)
def test_lab_and_loopback_are_allowed(host: str) -> None:
    assert is_authorized_target(host) is True


@pytest.mark.parametrize(
    "host",
    [
        "10.1.1.1",
        "192.168.1.20",
        "172.16.5.5",
        "203.0.113.50",
        "192.0.2.10",
        "198.51.100.5",
        "172.32.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "240.0.0.1",
        "100.64.1.1",
        "0.0.0.0",
        "ubuntu-dmz",
        "10.10.20.10/32",
        "::1",
        "",
    ],
)
def test_default_allowlist_rejects_everything_else(host: str) -> None:
    assert is_authorized_target(host) is False


def test_rfc1918_flag_widens_private_space_only() -> None:
    assert is_authorized_target("192.168.1.20", include_rfc1918=True) is True
    assert is_authorized_target("172.16.5.5", include_rfc1918=True) is True
    assert is_authorized_target("10.1.1.1", include_rfc1918=True) is True
    assert is_authorized_target("203.0.113.50", include_rfc1918=True) is False
    assert is_authorized_target("172.32.0.1", include_rfc1918=True) is False
    assert is_authorized_target("169.254.1.1", include_rfc1918=True) is False


def test_parse_ports_keeps_order_and_drops_duplicates() -> None:
    assert parse_ports("80, 22,80,100-102") == [80, 22, 100, 101, 102]


@pytest.mark.parametrize(
    "spec",
    ["", "80,", "0", "65536", "80-70", "abc", "1-1025"],
)
def test_parse_ports_rejects_bad_lists(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_ports(spec)


def test_refused_errno_is_closed() -> None:
    import errno

    assert state_from_errno(errno.ECONNREFUSED) == "closed"
    assert state_from_errno(errno.ETIMEDOUT) == "filtered"


def test_policy_error_does_not_open_a_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("socket should not be created")

    monkeypatch.setattr(socket, "socket", boom)
    with pytest.raises(PolicyError):
        scan_port("172.32.0.1", 80, 0.2, include_rfc1918=True)


def test_threaded_scan_on_loopback() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    open_port = listener.getsockname()[1]
    closed_ports: list[int] = []
    try:
        for _ in range(3):
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            closed_ports.append(probe.getsockname()[1])
            probe.close()
        results = scan_ports(
            "127.0.0.1",
            closed_ports + [open_port],
            timeout=0.5,
            workers=4,
        )
    finally:
        listener.close()
    by_port = {item.port: item.state for item in results}
    assert by_port[open_port] == "open"
    for port in closed_ports:
        assert by_port[port] == "closed"


def test_main_requires_authorized_flag(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--target", "127.0.0.1", "--ports", "80"])
    assert code == 2
    assert "authorized" in capsys.readouterr().err.lower()


def test_main_scans_loopback_listener(capsys: pytest.CaptureFixture[str]) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        code = main(
            [
                "--authorized",
                "--target",
                "127.0.0.1",
                "--ports",
                str(port),
                "--timeout",
                "0.5",
                "--workers",
                "2",
            ]
        )
    finally:
        listener.close()
    captured = capsys.readouterr()
    assert code == 0
    assert f"{port}/tcp open" in captured.out
    assert "authorized connect scan" in captured.err


def test_main_rejects_oversized_port_list(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        ["--authorized", "--target", "127.0.0.1", "--ports", "1-1025"]
    )
    assert code == 2
    assert "1024" in capsys.readouterr().err


def test_help_exits_zero() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
