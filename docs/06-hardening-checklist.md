# Lab 06 — CIS-style hardening checklist

This is a working checklist for the two operating systems in the lab, written
in the spirit of a CIS baseline: reduce who can log in, keep the patch level
current, and make sure authentication failures are recorded. It is not a copy
of a CIS benchmark, and checking a box here is not a certification.

Every row starts as TODO. Fill the status from the VM you actually built.
Where a control does not fit a lab VM, write the exception in the status
column instead of silently skipping it.

Do not paste working passwords, private keys, or `sshd -T` output that
includes a secret into this repository.

## Ubuntu server (10.10.20.10)

| Control | Why it matters | How to check | Status |
| --- | --- | --- | --- |
| Apply current updates | Known bugs in sshd and the kernel are how a lab server becomes a pivot | `apt list --upgradable` is empty after `apt update` | TODO |
| A repeating update method | One manual upgrade goes stale | unattended-upgrades for security updates, or a calendar reminder you keep | TODO |
| `PermitRootLogin no` | Direct root SSH removes a useful log and a useful control | `sshd -T` reports `permitrootlogin no` | TODO |
| Key login works before passwords go away | Locking yourself out does not harden anything | From 10.10.10.50, SSH with the key succeeds | TODO |
| `PasswordAuthentication no` | The lab 05 pattern depends on passwords existing | `sshd -T` reports `passwordauthentication no` after the key works | TODO |
| `MaxAuthTries` 3 or 4 | Slows a session that is guessing | `sshd -T` reports `maxauthtries` 3 or 4 | TODO |
| `AllowUsers labuser` | Extra local accounts cannot SSH in | only the lab account is listed | TODO |
| sudo limited to that account | Same idea for privilege | `getent group sudo` | TODO |
| No second uid 0 account | A hidden root-equivalent is a common leftover | `awk -F: '($3==0){print}' /etc/passwd` shows only root | TODO |
| `authorized_keys` mode 0600, directory 0700 | A world-readable key file is a key file | `stat` on `~/.ssh` and the file | TODO |
| Host firewall, default deny inbound | Defense in depth when pfSense is mis-ordered | UFW or firewalld enabled; SSH allowed from 10.10.10.50; agent egress still works | TODO |
| Persistent auth logs | The parser and the SIEM both need them | `/var/log/auth.log` or a persistent journal | TODO |
| Time sync to the gateway | Logs that disagree by minutes cannot be one incident | chrony or systemd-timesyncd pointed at 10.10.20.1 | TODO |
| Unused listeners closed | Less to reason about in the scan from lab 02 | `ss -lntup` matches the services you meant to run | TODO |
| Lab banner | Sets expectations on a shared lab | `/etc/issue.net` says this is a lab system | TODO |

Turn password authentication off only after lab 05, or the live detection
exercise has nothing to observe. The end state of the server is key-based SSH
from `10.10.10.50`.

The host firewall has to allow the Wazuh (or Splunk) agent to reach
`10.10.40.10`. Those sessions are outbound from the server. A default-deny
inbound policy still permits them once the state is established.

## Windows client (10.10.10.50)

| Control | Why it matters | How to check | Status |
| --- | --- | --- | --- |
| Windows Update current | Same reason as apt | Settings shows no pending security updates | TODO |
| Microsoft Defender real-time on | The client is the admin host; it is worth protecting | Windows Security overview | TODO |
| Firewall on for domain, private, and public | A lab VM often sits on a "public" profile by mistake | `Get-NetFirewallProfile` shows Enabled True | TODO |
| Separate admin and daily accounts | The account you browse with should not be a local admin | local users list | TODO |
| Guest account disabled | Unused logon path | local users | TODO |
| Remote Desktop off | It is not part of this lab's policy | System properties, Remote tab | TODO |
| SMBv1 off | Obsolete and commonly abused | Windows Features, or the SMB server configuration | TODO |
| Logon success and failure auditing | Gives you event 4625 and 4624 for lab 04 | Local Security Policy, Audit Policy | TODO |
| UAC on | Prompts before a silent elevation | default level, not "never notify" | TODO |
| Screen lock | The admin console is the keys to pfSense | a short idle timeout | TODO |
| BitLocker | Right control for a laptop you carry | On a personal laptop: on. On a lab VM that cannot encrypt: write "exception, VM" | TODO |
| Time sync to 10.10.10.1 | Same clock as the firewall log | `w32tm /query /source` | TODO |

## After the checklist

Run the lab 02 scan again from Kali. The open ports on the DMZ server should
be the ones you still intend to serve, and SSH from the lab VLAN should still
be filtered. A hardening pass that silently opens a port has moved the policy
in the wrong direction.

Next: [Incident response walkthrough](07-incident-response.md).
