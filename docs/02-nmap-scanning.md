# Lab 02 — Nmap scanning and how to read the result

Scan the lab to check the firewall policy from lab 01. The result is
interesting only when you can say which rule produced it.

Stay inside the four lab subnets. Do not point Nmap at the hypervisor's
upstream network, a home router, or any address outside this lab. The Python
scanner in this repo refuses that for you; Nmap will not.

## What the states mean

| State | What Nmap saw | What it usually means here |
| --- | --- | --- |
| open | SYN-ACK came back | A pass rule, and a service accepted the handshake |
| closed | TCP RST came back | The packet reached a host that has nothing on that port |
| filtered | No answer (drop) | A block rule, or the host is down. You cannot tell those apart from one probe |

pfSense **block** drops the packet, so Nmap says `filtered` and `--reason`
shows `no-response`. pfSense **reject** sends a RST, so Nmap says `closed`.
This lab uses block on the cross-zone denies on purpose: the lab host learns
less, and the firewall log is where the deny is recorded.

`--reason` is the flag that makes this visible. `-Pn` skips the ICMP host
discovery that a drop rule would also swallow; without it, a live host behind
a silent firewall can look like it is down.

`-sT` is a full TCP connect, the same idea as `tools/port_scanner.py`. It
does not need raw sockets. `-sS` is a half-open scan and needs root. Either
one is enough to read the policy. This lab does not use decoys, timing
tricks, or vulnerability scripts. Those do not help you see whether a rule
works.

## Run the same probe from two zones

Install Nmap on the Windows client or on Ubuntu, and use the copy on Kali.
From the admin host `10.10.10.50`:

```bash
nmap -sT -Pn -p 22,80,443,23 --reason 10.10.20.10
```

From Kali `10.10.30.10`, before the temporary SSH rule in lab 05:

```bash
nmap -sT -Pn -p 22,80,443 --reason 10.10.20.10
nmap -sT -Pn -p 22,80,445 --reason 10.10.10.50
```

### Illustrative pattern

This is the pattern the policy should produce. It is not a capture from a
running hypervisor. Paste your own output under it and keep the label.

From `10.10.10.50` to `10.10.20.10`:

```text
PORT    STATE    SERVICE REASON
22/tcp  open     ssh     syn-ack
80/tcp  open     http    syn-ack
443/tcp open     https   syn-ack
23/tcp  filtered telnet  no-response
```

Port 23 is filtered because no pass rule mentions it. The firewall dropped
the probe. You do not know, from this scan, whether anything would have
listened.

From `10.10.30.10` to `10.10.20.10` with the base policy (no SSH pass):

```text
PORT    STATE    SERVICE REASON
22/tcp  filtered ssh     no-response
80/tcp  open     http    syn-ack
443/tcp open     https   syn-ack
```

From `10.10.30.10` to `10.10.10.50`:

```text
PORT    STATE    SERVICE    REASON
22/tcp  filtered ssh        no-response
80/tcp  filtered http       no-response
445/tcp filtered microsoft-ds no-response
```

If Kali can see an open port on the Windows client, the LAB → LAN block is
missing or is below a wider pass. Fix the rule order before continuing.

### TODO

Replace the blocks above with the output you actually got, and note the
firewall log line that matches the filtered probes.

## Compare a local port with the path through the firewall

On the Ubuntu server, a port with no listener should be **closed** when you
scan loopback, because nothing drops the RST:

```bash
python3 tools/port_scanner.py --authorized --target 127.0.0.1 --ports 23
```

The same port number, scanned from the Windows client through pfSense, should
be **filtered**. `open` means a service and a pass rule. `closed` means the
host answered. `filtered` on a cross-zone port means the policy is in the
way, which is what you want for ports you did not pass.

The Python scanner checks the target before it opens a socket, scans one
host, and stops at 1024 ports. `--authorized` is your confirmation that the
host is yours. It still refuses addresses outside the lab unless you pass
`--include-rfc1918`, and that flag still refuses public addresses.

```bash
python3 tools/port_scanner.py --authorized \
  --target 10.10.20.10 --ports 22,80,443,23
```

Version detection (`-sV`) on the three ports you already decided are open is
enough if you want the service string for your notes. Keep it on the DMZ
server. Identification is the goal.

## What to write down

For each scan, record the source zone, the target, the state of each port,
and the rule that explains it. One paragraph is enough. If a state surprises
you, the firewall log decides the argument, not a second, louder scan.

Next: [Wireshark](03-wireshark-analysis.md).
