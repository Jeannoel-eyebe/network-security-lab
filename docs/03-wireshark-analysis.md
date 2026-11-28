# Lab 03 — Wireshark: TCP handshake, DNS, and HTTP

This lab reads three things you will see every time a browser opens a cleartext
site: the name lookup, the three-way handshake, and the HTTP headers. The DMZ
site is HTTP on port 80 so those headers are visible. A normal site on the
internet is HTTPS. On the wire you then see a TLS handshake, and the HTTP
filter stays empty. That is why defenders also collect logs on the host.

## Capture without mixing in the rest of the house

1. On pfSense, add a DNS host override: `lab.example` → `10.10.20.10`.
2. On the Ubuntu server, serve HTTP bound to the DMZ address only:

   ```bash
   sudo python3 -m http.server 80 --bind 10.10.20.10
   ```

   Stop it when you are done (`Ctrl-C`). Port 80 is lab-only.
3. On the Windows client, capture on the LAN adapter. Start the capture,
   then run:

   ```text
   nslookup lab.example
   ```

   and open `http://lab.example/` in a browser.
4. Stop the capture. Save a copy under `captures/` (gitignored). Commit the
   synthetic file `samples/lab-flows.jsonl` only.

Display filter to start with: `host 10.10.20.10`.

## DNS

Filter: `dns`.

A query has the QR bit clear. A response has QR set and the same transaction
ID. In this lab the client asks `10.10.10.1` (the firewall), not a resolver
on the internet.

| Field | What to check |
| --- | --- |
| Source / destination | Client `10.10.10.50` ↔ gateway `10.10.10.1`, UDP 53 |
| Query name | `lab.example` |
| Query type | A |
| Response | A record `10.10.20.10` if the override is in place |

If you also capture on the WAN NIC you may see the firewall's own upstream
query. That address is part of your home network. Leave it out of git.

Useful filters:

```text
dns.qry.name == "lab.example"
dns.flags.response == 0
```

## TCP handshake

Pick the HTTP session and use Follow > TCP Stream, or set `tcp.stream == N`
from a packet you already selected.

Three segments, in order:

| Step | Flags | Sequence / acknowledgement |
| --- | --- | --- |
| Client → server | SYN | Seq = x. No acknowledgement field that matters yet |
| Server → client | SYN, ACK | Seq = y. Ack = x + 1 |
| Client → server | ACK | Seq = x + 1. Ack = y + 1 |

Wireshark shows relative sequence numbers by default. The acknowledgement on
the SYN-ACK is the client's sequence plus one, because the SYN consumes one
sequence number. The same is true of the server's SYN.

Filters:

```text
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags.syn == 1 && tcp.flags.ack == 1
tcp.flags.syn == 0 && tcp.flags.ack == 1 && tcp.flags.push == 0
```

The third filter also matches later pure ACKs. The handshake is the first
one, before the GET.

The illustrative flow in `samples/lab-flows.jsonl` is this pattern:
`10.10.10.50:51515` completes a handshake to `10.10.20.10:80`, then sends a
segment with the HTTP host. A later SYN from `10.10.30.10` to port 22 has no
answer, which is what a drop rule looks like in a summary. Run:

```bash
python3 tools/pcap_summary.py --flows samples/lab-flows.jsonl
```

You should see one completed handshake and a single DNS name, `lab.example`.
On a capture of your own, the same command works if scapy is installed:

```bash
python3 tools/pcap_summary.py --pcap captures/lab.pcap
```

## HTTP

Filter: `http`.

The request line is `GET / HTTP/1.1`. The `Host` header should be
`lab.example` if you browsed the name, or `10.10.20.10` if you browsed the
address. The response code should be `200` from the temporary file server,
assuming the directory listing or a file you placed there.

That host header is what `tools/pcap_summary.py` pulls out of a pcap. It does
not reassemble a whole site. It is a check that the capture contains the
conversation you think it does.

If you also open `https://10.10.20.10/`, the `http` filter shows nothing for
that session. The client name, when it is sent, is in the TLS ClientHello
(SNI), and the rest of the request is encrypted. This lab does not decrypt
TLS.

## Questions

Answer these from your capture, in a few lines each.

1. What is the resolver address, and which zone does it sit in?
2. On the SYN-ACK, what is the acknowledgement number relative to the SYN?
3. What `Host` header did the browser send?
4. Does any SYN to port 22 from `10.10.30.10` get a SYN-ACK? It should not,
   until you deliberately open that rule in lab 05.
5. Why would the same method fail to show a URL path on a normal website?

## TODO

Screenshot the handshake with relative sequence numbers visible, from your
capture. Do not draw a fake packet list and commit it as a screenshot.

Next: [Monitoring](04-monitoring-setup.md).
