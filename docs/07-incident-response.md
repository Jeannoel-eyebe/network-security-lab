# Lab 07 — Incident walkthrough (NIST SP 800-61)

This is a tabletop of a simulated alert, **LAB-2026-001**. The evidence is
`samples/auth.log`. Nothing in this file happened on a production network.
The timestamps describe the sample I wrote, not a measured detection program.

## Which edition of 800-61

The walkthrough uses the four phases from NIST SP 800-61 Revision 2, because
that is still the lifecycle entry-level interviews expect:

1. Preparation
2. Detection and Analysis
3. Containment, Eradication, and Recovery
4. Post-Incident Activity

Revision 3 (2025) is a CSF 2.0 Community Profile. It organizes the same work
under Govern, Identify, Protect, Detect, Respond, and Recover. The notes in
each phase name the CSF function that lines up with it. Read the current NIST
publication when you want the exact wording; this page is a lab exercise.

## The alert

| Field | Value |
| --- | --- |
| ID | LAB-2026-001 |
| Status | Tabletop, synthetic log |
| Host | ubuntu-dmz, 10.10.20.10 |
| What the log shows | 10 failure lines from 10.10.30.10 between 09:14:01 and 09:14:19, usernames admin, guest, oracle, pi, root, test. No accepted login from that source. |
| Separate sample rows | 6 failure lines from 203.0.113.50 (TEST-NET-3). Fictional. Not a host in the address plan. |
| Benign line in the same file | 1 failure, then an accepted login, from 10.10.10.50 as labuser at 09:15:20 |

Parser output for this file is in lab 05. Use that report as the detection
record for the tabletop.

## 1. Preparation

CSF: Govern, Identify, Protect.

Preparation is whatever you did before the alert. In this lab that is the
zone design, the firewall log, the agent on the DMZ server, NTP, and this
checklist.

| Item | Where it lives | Ready? |
| --- | --- | --- |
| Asset list and addresses | README address plan | written |
| Who decides | you, this is a one-person lab | written |
| Firewall policy | lab 01 | TODO once the VM exists |
| Authentication logs shipping | lab 04 | TODO |
| Hardened SSH end state | lab 06 | TODO |
| A place to put notes | a local folder, not only chat | TODO |

For a personal lab the "jump bag" is a notes file, a copy of the address
plan, and access to the pfSense GUI from `10.10.10.50`. Write those down
before you need them.

## 2. Detection and analysis

CSF: Detect.

Goal: decide whether the alert is the exercise you just ran, an unexpected
use of the Kali VM, or a sign the server is exposed beyond the lab.

Questions to answer from the log, in order:

1. Which host was targeted, and which service?
2. Which source addresses failed, and how many lines did each produce?
3. Did any flagged source later succeed? In the sample, no. The only
   acceptance is from the admin PC.
4. Is the source inside the lab plan? `10.10.30.10` is Kali. `203.0.113.50`
   is not a lab host at all.
5. What else happened in the same window on the firewall? A pass on TCP 22
   from Kali means the temporary lab 05 rule was in place. A pass from an
   address outside `10.10.0.0/16` means the WAN policy is wrong.

Decision for the sample's Kali rows:

- You were running lab 05 at 09:14. This is expected test traffic. Record it
  as a test and move to the cleanup in phase 3.
- You were not running lab 05. Treat the Kali VM as untrusted even though you
  own it. The zone exists so that a tool VM cannot be assumed safe.
- Any source that is not one of the four lab subnets, including the
  fictional `203.0.113.50` rows if they ever show up in a live log: treat
  that as exposure. There is no legitimate path from TEST-NET-3 to this
  server.

Scope for the sample, stated narrowly: one host, one service, no successful
authentication from the flagged sources, no evidence in this file of a change
to the Windows client. You would still check, because the log in front of you
is not the whole disk. Checking looks like:

- `getent passwd` and `awk -F: '($3==0){print}' /etc/passwd` for unexpected
  accounts
- `authorized_keys` for the lab user and for root
- the firewall log for any flow from `10.10.30.10` to `10.10.10.0/24`

TODO once the VM exists: paste those command results into your private notes.
Do not invent them here.

Preserve the file before you rotate anything. Copy `auth.log` aside and write
down the time you copied it. In a personal lab you are not building a court
record. You are practicing the habit of keeping the original intact.

## 3. Containment, eradication, and recovery

CSF: Respond and Recover.

Containment matches the decision you already made.

**If it was the scheduled exercise.** Remove the temporary LAB → DMZ TCP 22
pass. Confirm from Kali that SSH times out and HTTP still works. Confirm the
sample-equivalent fact on the live log: no `Accepted` line from
`10.10.30.10`. Stop. You do not rebuild a server because a test you planned
produced the alert you planned.

**If Kali was not supposed to be trying passwords.** Remove any pass from the
lab VLAN to DMZ SSH. From the Ubuntu console (the hypervisor window, not SSH
from Kali), inspect accounts and `authorized_keys`. Rotate the lab SSH key.
If you cannot explain a new account or a new key, reinstall the VM. A lab
guest is disposable; a long cleaning session on a VM you do not trust is how
notes get confused.

**If the source is outside the lab.** Disconnect the server's virtual NIC in
the hypervisor, keep the disk, and keep the log copy. Then find the rule or
port forward that allowed the packets. The base design has no WAN pass and no
port forward. Recovery is a reinstall plus that rule removed.

Eradication, when you do it yourself rather than by reinstall:

- lock or remove any account you created for the test
- remove unknown keys
- set the SSH end state from lab 06 (no root login, no password
  authentication, `AllowUsers labuser`)

Recovery checks:

- admin key login from `10.10.10.50` succeeds
- Kali cannot open TCP 22
- the Wazuh or Splunk agent reconnects
- a single deliberate failed password from the admin PC shows up in the
  manager, so you know the detection still works

## 4. Post-incident activity

CSF: Identify and Govern. The lessons have to land back in the design, or
this was a story rather than a lab.

Lessons the sample is there to teach:

| Lesson | Change |
| --- | --- |
| SSH from the lab VLAN is a test window | The pass rule is temporary and logged. The base policy does not include it. |
| Password authentication is what made the pattern possible | Lab 06 turns it off after the exercise. |
| A source outside the four subnets would mean exposure | Alert on SSH failures whose source is not in `10.10.0.0/16`. The `203.0.113.50` rows exist so the parser has a case to point at. |
| The admin's single typo is not the same event | The threshold is 5 so `10.10.10.50` stays unflagged in the sample. Tune it on the live log if a real admin trips it. |

Write a short note in your own words: what you thought it was, what you
checked, what you changed. Five to ten sentences is enough.

## Report skeleton

Copy this into your notes for the live run. Leave the TODOs until you have
the artifact.

```text
ID: LAB-2026-001
Status: tabletop | live exercise
Summary:
  One or two sentences.

Detection
  Source log:
  Parser threshold and flagged sources:
  SIEM rule id (from your manager): TODO

Analysis
  Targeted host and service:
  Did a flagged source authenticate successfully:
  Other hosts touched (firewall log): TODO

Actions
  Temporary firewall rule removed at:
  Accounts or keys changed:
  Rebuild, if you chose one:

Evidence
  Log copy and the time you copied it:
  Firewall log export: TODO
  Dashboard screenshot: TODO

Lessons written back into the lab:
```

Next step after a live run: update the Observed column in lab 01, and keep
the screenshots as your own files.
