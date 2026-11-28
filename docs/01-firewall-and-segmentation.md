# Lab 01 — Firewall rules and segmentation

The point of this lab is a network that fails closed. A host in one zone can
do the few things written down below, and the firewall logs the rest.

pfSense is stateful. A pass rule for new traffic also allows the return
packets. The Cisco file in `configs/lab-switch.cfg` is the same policy written
as stateless IOS ACLs, where return traffic needs an `established` line.
Build one enforcement point. Do not route the same subnets on both pfSense
and a Layer-3 switch.

## Address plan

| Zone | VLAN | Subnet | Gateway | Host |
| --- | --- | --- | --- | --- |
| LAN | 10 | 10.10.10.0/24 | 10.10.10.1 | Windows client 10.10.10.50 |
| DMZ | 20 | 10.10.20.0/24 | 10.10.20.1 | Ubuntu server 10.10.20.10 |
| LAB | 30 | 10.10.30.0/24 | 10.10.30.1 | Kali 10.10.30.10 |
| MGMT | 40 | 10.10.40.0/24 | 10.10.40.1 | Wazuh (or Splunk) 10.10.40.10 |
| WAN | — | hypervisor NAT | from the hypervisor | pfSense WAN, DHCP |

Give every guest the static address in the table. Host-specific rules depend
on those addresses staying put.

## Two ways to attach the zones

**Separate virtual NICs (start here).** Create four internal or host-only
networks, one per zone. Give pfSense four NICs plus a WAN NIC on the
hypervisor NAT. You do not need a switch VM. The Cisco file is still worth
reading, because it is the same policy in a syntax interviews ask for.

**One trunk.** One port group in promiscuous / trunk mode, VLANs 10, 20, 30,
and 40 on pfSense, and the Section A config on a lab switch or in Packet
Tracer. Section A of the Cisco file is this design. Section B replaces
pfSense and should not be pasted onto a switch that sits under pfSense.

Keep every lab NIC off the bridged "home LAN" adapter. See
[ethical-use.md](ethical-use.md).

## Build pfSense

1. Install pfSense from the official image. Give it the WAN NIC and the four
   zone NICs. Assign the gateways in the table. Do not put a public address
   on WAN; accept DHCP from the hypervisor.
2. Leave inbound WAN at the default deny. Do not add a pass rule on WAN and
   do not create a port forward.
3. The "Block private networks" option on WAN drops inbound RFC 1918 sources.
   VirtualBox NAT is often `10.0.2.0/24`. If the WAN interface never gets a
   DHCP lease, uncheck that box and confirm WAN still has no pass rule.
4. Enable the DNS Resolver and the NTP server. Clients in every zone use
   their own gateway (`10.10.x.1`) for DNS and time. If the resolver
   forwards upstream, write that address in private notes. Leave a real
   resolver address out of git.
5. Optional: add a host override so `lab.example` resolves to `10.10.20.10`.
   Lab 03 uses that name.

The default LAN rule on a new pfSense install is "pass LAN net to any".
The work in this lab is to replace that rule. Add the passes below and test
them before you disable the wide rule. Leave the built-in anti-lockout rule
in place until an explicit pass from `10.10.10.50` to this firewall on TCP
443 and TCP 22 is working.

## Aliases

Create these under Firewall > Aliases so the rules stay readable.

| Alias | Value |
| --- | --- |
| Admin_PC | 10.10.10.50 |
| DMZ_Server | 10.10.20.10 |
| Kali_Host | 10.10.30.10 |
| SIEM | 10.10.40.10 |
| LAN_NET | 10.10.10.0/24 |
| DMZ_NET | 10.10.20.0/24 |
| LAB_NET | 10.10.30.0/24 |
| MGMT_NET | 10.10.40.0/24 |

Every rule gets a description. Turn on logging for every block rule.

## Rules

pfSense evaluates the rules on the interface where the packet arrives, top to
bottom, first match. "This Firewall" means the firewall itself.

### LAN

| Action | Source | Destination | Port | Description |
| --- | --- | --- | --- | --- |
| Pass | Admin_PC | This Firewall | TCP 443, TCP 22 | Manage pfSense |
| Pass | Admin_PC | DMZ_Server | TCP 80, TCP 443 | Browse the lab site |
| Pass | Admin_PC | DMZ_Server | TCP 22 | Admin SSH |
| Pass | Admin_PC | SIEM | TCP 443 | Dashboard |
| Pass | Admin_PC | SIEM | TCP 1514, TCP 1515 | Wazuh agent |
| Pass | LAN_NET | This Firewall | TCP/UDP 53, UDP 123, ICMP echo | DNS, time, ping the gateway |
| Block | LAN_NET | LAB_NET | any | Users do not reach the lab VLAN |
| Block | LAN_NET | DMZ_NET | any | Anything not passed above |
| Pass | Admin_PC | any | TCP 80, TCP 443 | Guest OS updates |
| Block | any | any | any | Explicit deny, logged |

There is no pass from LAN to the lab VLAN. The update rule sits below the
block rules, so it cannot open HTTP into the lab or the DMZ beyond the
earlier passes.

### DMZ

| Action | Source | Destination | Port | Description |
| --- | --- | --- | --- | --- |
| Pass | DMZ_Server | SIEM | TCP 1514, TCP 1515 | Wazuh agent |
| Pass | DMZ_NET | This Firewall | TCP/UDP 53, UDP 123, ICMP echo | DNS, time, ping the gateway |
| Block | DMZ_NET | LAN_NET | any | No path back to users |
| Block | DMZ_NET | LAB_NET | any | No path to the lab VLAN |
| Block | DMZ_NET | MGMT_NET | any | Nothing except the agent ports above |
| Pass | DMZ_Server | any | TCP 80, TCP 443 | Package updates |
| Block | any | any | any | Explicit deny, logged |

### LAB

| Action | Source | Destination | Port | Description |
| --- | --- | --- | --- | --- |
| Pass | Kali_Host | DMZ_Server | TCP 80, TCP 443 | Observe the lab site |
| Pass | LAB_NET | This Firewall | TCP/UDP 53, UDP 123, ICMP echo | DNS, time, ping the gateway |
| Block | LAB_NET | LAN_NET | any | Lab host cannot touch the Windows client |
| Block | LAB_NET | MGMT_NET | any | Lab host cannot touch the manager |
| Block | LAB_NET | DMZ_NET | any | SSH stays closed until lab 05 |
| Block | any | any | any | No internet from Kali |

Do not add a pass to "any" on this interface. Update Kali before you isolate
it, or add a temporary TCP 80/443 pass to WAN, use it, and remove it the
same day.

Lab 05 adds one temporary pass, `Kali_Host` to `DMZ_Server` TCP 22, above the
block to `DMZ_NET`. Remove it at the end of that lab. pfSense will still
allow the return packets while the pass exists. You do not add a reverse
rule.

### MGMT

| Action | Source | Destination | Port | Description |
| --- | --- | --- | --- | --- |
| Pass | MGMT_NET | This Firewall | TCP/UDP 53, UDP 123, ICMP echo | DNS, time, ping the gateway |
| Block | MGMT_NET | LAB_NET | any | Manager does not browse the lab |
| Block | MGMT_NET | LAN_NET | any | Manager does not browse user hosts |
| Block | MGMT_NET | DMZ_NET | any | Agents call the manager, not the reverse |
| Pass | SIEM | any | TCP 80, TCP 443 | Package updates |
| Block | any | any | any | Explicit deny, logged |

Leave the Wazuh indexer port (TCP 9200) and the API (TCP 55000) off these
lists. They stay on the manager. Add TCP 55000 from `Admin_PC` only if you
actually call the API.

If you install Splunk Free instead of Wazuh, replace TCP 1514 and 1515 with
TCP 9997. Dashboard access then uses TCP 8000 from `Admin_PC`, or TCP 443 if
you put a reverse proxy in front. Pick one product.

## Check the policy

Run these from each guest after the wide "LAN to any" rule is disabled.
Write what you observed in the last column. The Expected column is the
design, not a claim that a hypervisor was already built.

| From | Test | Expected | Observed |
| --- | --- | --- | --- |
| 10.10.10.50 | `curl -m 5 http://10.10.20.10/` | HTTP response | TODO |
| 10.10.10.50 | `ssh labuser@10.10.20.10` | SSH prompt | TODO |
| 10.10.10.50 | `ping -c 2 10.10.30.10` | timeout, block log | TODO |
| 10.10.30.10 | `curl -m 5 http://10.10.20.10/` | HTTP response | TODO |
| 10.10.30.10 | `ssh -o ConnectTimeout=5 labuser@10.10.20.10` | timeout | TODO |
| 10.10.30.10 | `ping -c 2 10.10.10.50` | timeout, block log | TODO |
| 10.10.20.10 | `curl -m 5 http://10.10.10.50/` | timeout, block log | TODO |
| 10.10.20.10 | `ping -c 2 10.10.30.10` | timeout, block log | TODO |
| 10.10.40.10 | browser from the Windows host to `https://10.10.40.10/` | dashboard, after lab 04 | TODO |

Ping across zones is supposed to fail. HTTP from the admin PC and from Kali
to the DMZ server is supposed to work. That contrast is the lab.

On Status > System Logs > Firewall, filter for `10.10.30.10` and confirm the
block-to-LAN rule is the one incrementing. A deny that never logs is a guess.

## TODO

Screenshot the LAN rule list after the wide pass rule is gone, and screenshot
one logged block from Kali to the Windows host. Take both from your own
firewall. Do not commit an image from someone else's write-up.

Next: [Nmap scanning](02-nmap-scanning.md).
