# Lab 05 — Detecting a run of failed SSH logins

The sample log already contains the pattern. Run the parser before the VMs
exist. The live steps further down are optional until the lab is built, and
they stay manual: you type a few wrong passwords into your own server. This
lab does not use a wordlist tool.

## What "flagged" means

`tools/log_parser.py` counts lines, not sessions. OpenSSH often writes both
an "Invalid user" line and a "Failed password" line for one guess, so a
threshold is a log-line threshold. The sample was written with one failure
line per attempt so the count matches the story.

A flagged source met the threshold. That is a password-guessing pattern.
Confirm it before you call it an incident. Lab 07 is that confirmation,
using this same file as a tabletop.

## Run the sample

From the repository root:

```bash
python3 tools/log_parser.py samples/auth.log
```

The process exits 1 when anything is flagged. That is the detection result,
not a crash. Exit 0 means the file parsed and no source reached the
threshold. Exit 2 means the arguments were wrong.

Current output, which the tests lock in:

```text
SSH failed-login report
file: samples/auth.log
threshold: 5
failure_lines: 17
accepted_logins: 1
flagged_sources: 2

sources:
10.10.30.10  failures=10  flag=yes  first=Nov 28 09:14:01  last=Nov 28 09:14:19  users=admin, guest, oracle, pi, root, test
203.0.113.50  failures=6  flag=yes  first=Nov 28 09:22:01  last=Nov 28 09:22:11  users=root, ubuntu
10.10.10.50  failures=1  flag=no  first=Nov 28 09:15:01  last=Nov 28 09:15:01  users=labuser

accepted:
Nov 28 09:15:20  user=labuser  source=10.10.10.50  host=ubuntu-dmz

note: flag=yes means failure lines from that source met the threshold (a password-guessing pattern). Confirm the activity before treating it as an incident.
```

How to read it:

| Source | What it is | What you should think |
| --- | --- | --- |
| 10.10.30.10 | The lab Kali host | Ten failures in about 18 seconds, six different names, no success. This is the pattern lab 07 walks through. |
| 203.0.113.50 | TEST-NET-3, a fictional address in the sample | It is not a machine in the address plan. On a live server this source should be impossible. If you ever see a non-lab address here, the host is reachable from outside the four zones. |
| 10.10.10.50 | The Windows admin PC | One failure, then an accepted login. That is a person who mistyped once. It is under the threshold on purpose. |

JSON, for anything you want to diff later:

```bash
python3 tools/log_parser.py samples/auth.log --json
```

## Repeat it on the live lab

Do this only after lab 01 and lab 04 are in place, and only against
`10.10.20.10`.

1. On pfSense, above the LAB → DMZ block, add a pass from `Kali_Host` to
   `DMZ_Server` TCP 22. Log it. Apply the change. On the Cisco Section B
   example this is the commented pair: a permit on `LAB-IN` and an
   `established` return on `DMZ-IN`. pfSense needs only the forward pass.
2. From Kali, start SSH to `labuser@10.10.20.10` and submit a wrong password
   several times. Stop while you are still in single digits. Do not point
   this at any other host.
3. On Ubuntu, read the result:

   ```bash
   sudo tail -n 50 /var/log/auth.log
   ```

   If the file does not exist (some Ubuntu installs keep sshd in the journal
   only):

   ```bash
   journalctl -u ssh -n 50 --no-pager
   ```

4. Copy those lines to a file and run the parser with the same threshold:

   ```bash
   python3 tools/log_parser.py ./live-auth.log --threshold 5
   ```

5. In Wazuh or Splunk, find the same source and the same minute. Write down
   the rule or saved search that fired, using the ID from your manager, not
   a number copied from memory.
6. Delete the temporary TCP 22 pass. From Kali, confirm SSH to the server
   times out again and that HTTP still works.

## What you should be able to say

In a few sentences: who connected, to which host, how many failure lines,
whether any of them were followed by a success from that same source, and
what you changed in the firewall when you were done. For the sample, the
success in the file is from `10.10.10.50`, the admin PC, not from the source
that was flagged.

Next: [Hardening checklist](06-hardening-checklist.md).
