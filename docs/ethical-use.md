# Ethical use

This repository is a personal lab for learning defensive network security. The
labs, sample data, and tools exist so Jean Noel Eyebe can practice on systems
he controls and show that work to reviewers.

## Who you may test

Run scans, log exercises, and packet captures only against hosts you own or
hosts where you have written permission. In this project that means:

- the four lab subnets `10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24`, and `10.10.40.0/24`
- loopback on a machine you are sitting at

`--include-rfc1918` on the port scanner also allows other RFC 1918 addresses.
Use that only for a different private lab you own. The flag is not permission
to scan an employer network, a school network, a friend, or a customer.

The Kali VM is part of the lab and is still treated as untrusted. It has no
general path to the internet in the base policy. Do not bridge any lab NIC
onto a home or office LAN. Use internal or host-only virtual switches.

## What the tools will not do

`tools/port_scanner.py` opens TCP connections. Before it creates a socket it
checks the target. Hostnames are rejected so the tool cannot follow DNS to an
address outside the allowlist. Public addresses, documentation ranges,
link-local, multicast, and shared address space are rejected. One run accepts
a single host and at most 1024 ports.

The log parser and the pcap summary only read files you give them. They do
not contact the addresses they find.

## Sample data

`samples/auth.log` and `samples/lab-flows.jsonl` are synthetic. They were
written for the tests and the labs. `203.0.113.50` is an IANA documentation
address (TEST-NET-3, RFC 5737). It is a fictional source in a log file. The
scanner will not connect to it.

Live captures go in `captures/`, which is gitignored. If a real capture
contains an upstream resolver address, keep that file local.

## What this repository does not contain

The labs stop at policy, visibility, and response. They do not include
exploitation steps, credential attacks, wordlist tools, or malware. The
detection exercise uses a handful of passwords you type by hand into your own
SSH server, then you turn the temporary rule back off.

Accessing a system without authorization is a crime in the United States
under the Computer Fraud and Abuse Act and is illegal in other countries
under their own computer-misuse laws. This page is a lab rule, not legal
advice.

## How to talk about the project

Describe it as a personal lab and a study aid. Do not describe it as work
done for an employer, a client, or a measured production program. Screenshots
in the docs are marked TODO until they are captured from this lab.
