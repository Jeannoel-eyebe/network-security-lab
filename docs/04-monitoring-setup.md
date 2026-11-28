# Lab 04 — Wazuh or Splunk Free

Build one manager, on `10.10.40.10`, and send it the Ubuntu server and the
Windows client. Wazuh is the default in this lab because the all-in-one
install is free and does not have a daily ingest cap. Splunk Free is the
alternative; the free license is capped (500 MB/day), which is enough for
these VMs and easy to outgrow if you point it at noisy logs.

The firewall rules in lab 01 already match Wazuh (TCP 1514 and 1515 from the
agents, TCP 443 from the admin PC). If you choose Splunk, switch those agent
ports to TCP 9997 and open the Splunk web port from `10.10.10.50` only.

## Wazuh (default)

Use a current stable all-in-one install on the MGMT VM. The vendor's sizing
and install steps change between releases, so follow the official quickstart
for the version you download, and check the file the way that document says
to check it (repository signature or published checksum). Install the
manager, the indexer, and the dashboard on `10.10.40.10` only.

Lab choices that are easy to get wrong:

- The agent manager address is `10.10.40.10`, not a hostname you have not
  created.
- Agents start the connection. The pass rules are on LAN and DMZ, destination
  MGMT, ports 1514 and 1515. You do not open those ports on WAN.
- Leave the indexer on port 9200 bound to the manager. Do not add a firewall
  pass for it from other zones.
- Give the dashboard a password you keep locally. Do not put it in git.

Install the agent on Ubuntu (`10.10.20.10`) and on Windows (`10.10.10.50`).
In the dashboard, both agents should reach an active state. If one stays
disconnected, check the firewall log for denies from that source to
`10.10.40.10` before you reinstall anything.

What you want collected:

| Host | Log | Why |
| --- | --- | --- |
| Ubuntu | `/var/log/auth.log`, or the sshd journal if that file is not present | Lab 05 reads SSH failures here |
| Windows | Security log, especially event 4625 | Failed logons |
| Either | Agent status itself | A silent agent is a finding |

Stock sshd rules already describe failed passwords and repeated failures from
the same source. Rule numbers move between ruleset versions. On the manager,
search the local sshd rules for "Failed password" and for the correlation
rule that counts those failures, and write down the IDs your install is
actually using.

Generate one failed SSH login from the Windows client to the Ubuntu server
(a single wrong password, then a correct one). Within a couple of minutes the
dashboard should show an authentication-failure event for `10.10.20.10`. The
repeated-failure case is lab 05.

## Splunk Free (alternative)

Install the current Splunk Free `.deb` (or the equivalent package) on
`10.10.40.10`. Set the admin password locally. In Settings > Forwarding and
receiving, add a receive port of TCP 9997.

Install the universal forwarder on Ubuntu. A minimal `inputs.conf` monitor
of `/var/log/auth.log` (or the journald input the current forwarder
documents) is the whole collection path this lab needs. Send it to
`10.10.40.10:9997`.

After one wrong SSH password, search the raw text:

```text
"Failed password" 10.10.30.10
```

Use the sourcetype you actually see. Field names such as `src` appear after
the platform extracts them; until then, search the text. Save the search that
matches your sourcetype. A scheduled search or a threshold alert on that
pattern is the Splunk version of the detection in lab 05.

On Windows, install the forwarder and collect the Security event log. Event
4625 is a failed logon. Fields worth reading: the account name, the source
address, the logon type (3 is a network logon, 10 is Remote Desktop), and
the status code. An illustrative shape, not an export from a real host:

```text
EventID: 4625
TargetUserName: labuser
IpAddress: 10.10.30.10
LogonType: 3
Status: 0xC000006D
```

`0xC000006D` is a bad username or password. Confirm the code in Microsoft's
documentation when you write it into notes, and confirm the event in your own
log once the VM exists.

## How you know it is working

1. Both agents (or forwarders) are connected.
2. One deliberate failed SSH from `10.10.10.50` shows up within a few minutes.
3. A block in the pfSense log and a failure in the auth log refer to the same
   minute. If they do not, fix NTP before you trust either clock. Every zone
   is allowed to ask its gateway for time.

## TODO

Screenshot the agent list and one SSH failure event from your dashboard.
Take the image from this lab after it is built.

Next: [Brute-force detection](05-brute-force-detection.md).
