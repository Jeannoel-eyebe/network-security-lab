# Segmented Network Security Lab

[![CI](https://github.com/Jeannoel-eyebe/network-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Jeannoel-eyebe/network-security-lab/actions/workflows/ci.yml)

Personal home-lab design and detection tooling by Jean Noel Eyebe.

I am an entry-level IT and cybersecurity job seeker (MS Cybersecurity,
(ISC)² CC, network technician training, Cisco PC Technician). This repository
is how I practice segmentation, monitoring, and incident handling. It is a
study lab. It does not describe work done for an employer or a client.

The Python tools and the sample data run today. The labs are the build steps
for the virtual machines. Screenshots are marked TODO until they come from
that build.

## Architecture

Four zones meet on a pfSense firewall. The firewall is stateful and fails
closed. Kali sits in its own VLAN and is treated as untrusted, including by
me, because that is the point of the zone. Logs go to a manager on a
management subnet. The default manager is Wazuh. Splunk Free is the
documented alternative.

```mermaid
flowchart TB
  wan["Hypervisor NAT WAN<br/>no inbound forwards"]
  fw["pfSense<br/>stateful, default deny"]

  subgraph lanZone ["VLAN 10 LAN 10.10.10.0/24"]
    win["Windows client<br/>10.10.10.50"]
  end

  subgraph dmzZone ["VLAN 20 DMZ 10.10.20.0/24"]
    ubuntu["Ubuntu server<br/>10.10.20.10"]
  end

  subgraph labZone ["VLAN 30 LAB 10.10.30.0/24"]
    kali["Kali<br/>10.10.30.10"]
  end

  subgraph mgmtZone ["VLAN 40 MGMT 10.10.40.0/24"]
    siem["Wazuh or Splunk Free<br/>10.10.40.10"]
  end

  wan --- fw
  fw --- win
  fw --- ubuntu
  fw --- kali
  fw --- siem
  ubuntu -.->|"agent logs"| siem
  win -.->|"agent logs"| siem
```

```mermaid
flowchart LR
  admin["Admin PC<br/>10.10.10.50"]
  dmz["DMZ server<br/>10.10.20.10"]
  kali["Kali<br/>10.10.30.10"]
  mgr["Manager<br/>10.10.40.10"]

  admin -->|"TCP 80, 443, 22"| dmz
  admin -->|"TCP 443, 1514, 1515"| mgr
  dmz -->|"TCP 1514, 1515"| mgr
  kali -->|"TCP 80, 443"| dmz
```

Kali has no path to the Windows client and no general path to the internet.
SSH from Kali to the DMZ server is a temporary, logged rule used in the
detection lab and then removed. Return traffic is allowed by pfSense state.
The IOS example has to permit that return traffic itself, because a classic
extended ACL is not a state table. Both versions are in
[`configs/lab-switch.cfg`](configs/lab-switch.cfg). Section A is a Layer-2
switch under pfSense. Section B is a multilayer switch used instead of
pfSense. Paste one section, not both.

| Zone | VLAN | Subnet | Gateway | Host |
| --- | --- | --- | --- | --- |
| LAN | 10 | 10.10.10.0/24 | 10.10.10.1 | Windows client 10.10.10.50 |
| DMZ | 20 | 10.10.20.0/24 | 10.10.20.1 | Ubuntu server 10.10.20.10 |
| LAB | 30 | 10.10.30.0/24 | 10.10.30.1 | Kali 10.10.30.10 |
| MGMT | 40 | 10.10.40.0/24 | 10.10.40.1 | Wazuh or Splunk 10.10.40.10 |

WAN takes DHCP from the hypervisor NAT. There is no inbound pass and no port
forward. Every address in the plan is RFC 1918. The one documentation address
in the repo, `203.0.113.50`, appears only as a fictional source inside the
synthetic auth log (TEST-NET-3, RFC 5737). The scanner will not connect to it.

## What the zones are for

The DMZ server is the host I assume will be probed. The lab VLAN is where
scans and the SSH exercise start, and it is walled off from the Windows
client so a test cannot wander onto the admin machine. The management VLAN
holds the logs. Agents open the connection to the manager, so the manager
does not need a path into the other zones. That layout is the whole security
argument of the project: a loud VLAN, a quiet VLAN, and a place for the
record to land.

## Status

| Piece | In this repository | On a hypervisor |
| --- | --- | --- |
| Address plan, firewall policy, labs | Written | TODO: build the VMs |
| Cisco VLAN and ACL example | Written, as study text | TODO: Packet Tracer or a lab switch, if you want that path |
| Port scanner, log parser, pcap summary | Tested in CI | Run the commands below |
| Sample auth log and flow records | Synthetic | TODO: keep live captures in `captures/` |
| Firewall and SIEM screenshots | TODO | TODO: your own images only |

## Layout

```text
configs/lab-switch.cfg     VLANs, trunks, and extended ACLs
docs/                      labs and the ethical-use rules
samples/auth.log           synthetic SSH log
samples/lab-flows.jsonl    synthetic DNS, HTTP, and handshake flows
tools/                     port scanner, log parser, pcap summary
tests/                     pytest
.github/workflows/ci.yml   flake8 and pytest
```

## Labs

| Lab | What you practice |
| --- | --- |
| [Ethical use](docs/ethical-use.md) | The boundary for every command in the repo |
| [01 Firewall and segmentation](docs/01-firewall-and-segmentation.md) | pfSense zones, rule order, what to verify |
| [02 Nmap](docs/02-nmap-scanning.md) | open, closed, and filtered, tied back to a rule |
| [03 Wireshark](docs/03-wireshark-analysis.md) | DNS, the TCP handshake, and an HTTP host header |
| [04 Monitoring](docs/04-monitoring-setup.md) | Wazuh all-in-one, or Splunk Free, on the MGMT subnet |
| [05 Failed SSH logins](docs/05-brute-force-detection.md) | Threshold the sample log, then a manual live run |
| [06 Hardening](docs/06-hardening-checklist.md) | A CIS-style checklist for the Windows client and Ubuntu server |
| [07 Incident response](docs/07-incident-response.md) | NIST SP 800-61 phases on simulated alert LAB-2026-001 |

## Tools

Python 3.10 or newer. The scanner opens TCP connections and will not run
without `--authorized`. Default targets are loopback and the four lab
subnets. `--include-rfc1918` adds other private space you own. Public
addresses and hostnames are refused either way. One run is a single host and
at most 1024 ports.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python3 tools/port_scanner.py --authorized \
  --target 10.10.20.10 --ports 22,80,443

python3 tools/log_parser.py samples/auth.log

python3 tools/pcap_summary.py --flows samples/lab-flows.jsonl
```

`samples/auth.log` is synthetic. The parser exits 1 because two sources meet
the default threshold of 5: `10.10.30.10` (10 failure lines) and
`203.0.113.50` (6). The admin PC has one failure and then a successful
login, so it is not flagged. Lab 05 prints the full report.

The pcap summary reads JSONL with no extra library. `--pcap` needs scapy,
which is listed in `requirements.txt` and imported only when you ask for a
pcap. scapy is GPL-licensed and is not vendored here. On the sample flows the
summary reports one completed handshake, `10.10.10.50:51515 -> 10.10.20.10:80`,
plus a DNS query and an HTTP host of `lab.example`.

```bash
flake8 tools tests
pytest
```

## Screenshots

TODO, from the lab after you build it. Do not commit a stock image or a
mock dashboard.

- TODO: pfSense LAN rules with the default "pass any" rule removed
- TODO: a logged block from `10.10.30.10` toward `10.10.10.50`
- TODO: the Wazuh or Splunk event for the SSH exercise
- TODO: a Wireshark handshake from your own capture

## Ethics

Only systems you own or have written permission to test. The short version
is [docs/ethical-use.md](docs/ethical-use.md). Unauthorized access is illegal.

## License

[MIT](LICENSE). Copyright 2026 Jean Noel Eyebe.
