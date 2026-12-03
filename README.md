# Active Directory Attack Detection Lab (Wazuh SIEM)

**Building and tuning SIEM detections for password spray and brute-force attacks against a Windows domain.**

This is a home SOC lab I built to answer a practical detection-engineering question: does a default Wazuh install actually catch a realistic password-spray attack, and if not, what does it take to detect it reliably without burying analysts in false positives?

The short answer is that the defaults catch a loud brute force but miss a slow, patient spray. This repository documents the build, the two attacks, the detection gap, the custom rules that close it, and the tuning that stops those rules firing on everyday mistyped passwords.

## Objective

Run the detection-engineering loop end to end on my own build: stand up a realistic Active Directory environment, emulate a known attack technique, check whether the SIEM's default rules catch it, write detection logic where they do not, and validate that the new rules fire on the attack without firing on normal activity. Password spraying (MITRE T1110.003) is the technique, because it is common, it defeats naive thresholds, and the gap between catching it and missing it is a clean test of the detection logic.

## Contents

- [Architecture](#architecture)
- [The environment](#the-environment)
- [The attacks](#the-attacks)
- [Detection with the default rules](#detection-with-the-default-rules)
- [Custom rules](#custom-rules)
- [Tuning out false positives](#tuning-out-false-positives)
- [Results](#results)
- [Notes and findings](#notes-and-findings)
- [Next steps](#next-steps)
- [Repository layout](#repository-layout)

## Architecture

![Lab architecture: a Kali attacker, a Windows AD domain controller and workstation, and a Wazuh SIEM, all on an isolated network](images/architecture.svg)

| Machine | Role | OS | IP |
| --- | --- | --- | --- |
| DC01 | Domain controller (lab.local) | Windows Server 2025 | 10.10.10.10 |
| WAZUH | SIEM, Wazuh 4.14 all-in-one | Ubuntu Server 24.04.5 LTS | 10.10.10.20 |
| CLIENT01 | Domain-joined workstation | Windows 10 Pro | 10.10.10.30 |
| KALI-LAB | Attacker | Kali Linux 2024.4, NetExec | 10.10.10.40 |

All four machines run in VirtualBox on an isolated internal network with no route to the internet. Wazuh agents on DC01 and CLIENT01 forward Windows Security events to the manager for analysis.

![The four virtual machines in VirtualBox](images/01-lab-virtualbox.png)
*The four VMs: domain controller, workstation, SIEM and attacker, each snapshotted at the finished state.*

## The environment

- A single-forest Active Directory domain (lab.local) with six users split across IT Staff and Finance organisational units.
- One account given a deliberately weak password, to model the credential reuse an attacker relies on.
- A honey account (`svc_backup`) that no legitimate process ever touches, so any logon attempt against it is suspicious by definition.
- Failed-logon auditing enabled on both Windows hosts. This is off by default, and without it the attacks would generate no Event 4625 records at all, so turning it on is the first thing that makes any of the detection possible.

![The six domain users listed in PowerShell](images/02-domain-users.png)
*The six lab accounts in the LabUsers OU, including the `svc_backup` honey account.*

![Both agents showing as active in the Wazuh dashboard](images/03-wazuh-agents.png)
*DC01 and CLIENT01 reporting to Wazuh as active agents, ready to ship authentication events.*

## The attacks

Two attacks launched from Kali with NetExec over SMB, chosen to sit at opposite ends of the noisy-versus-patient spectrum.

**Attack A, slow password spray (MITRE T1110.003).** One common password tried against all six accounts, 40 to 60 seconds apart. This is how a careful attacker avoids account lockouts and blends into ordinary failure noise.

![NetExec spraying one password across the six accounts](images/04-spray-netexec.png)
*The slow spray: one password against every account, spaced out. Five failures and one success, the account with the weak password.*

**Attack B, fast brute force (MITRE T1110.001).** Eight passwords fired at a single account as fast as the tool allows. Loud and obvious.

![NetExec firing eight passwords at one account](images/06-bruteforce-netexec.png)
*The fast brute force: eight guesses against a single account in seconds.*

## Detection with the default rules

Wazuh ships with rules for Windows authentication:

- Rule **60122** logs each individual failed logon at level 5.
- Rule **60204**, "Multiple Windows Logon Failures", aggregates them. It fires at level 10 once it sees `MS_FREQ` (8 by default) failures from one source within a 240-second window.

The results were a clean split.

**Attack A was missed.** It produced only five failures (one account's password happened to be valid), spread across roughly four minutes. That is below the count threshold and stretched near the edge of the time window, so it generated nothing but scattered level-5 events. No aggregate alert ever fired.

![Wazuh showing only individual level-5 logon failures from the spray](images/05-spray-default-rules.png)
*The spray in Wazuh: every failure logged as a level-5 event (rule 60122), but no aggregate "multiple failures" alert. At level 5 it never rises above background noise.*

**Attack B was caught.** Eight failures in seconds comfortably crossed the threshold and raised a 60204 alert.

![The default aggregate rule firing on the brute force](images/07-default-60204.png)
*The fast brute force did trip the default rule 60204 at level 10. The loud attack is caught out of the box; the patient one is not.*

That gap is the whole point of the lab: a real spray slips straight past the out-of-the-box detection.

## Custom rules

Two rules added to `local_rules.xml`.

**100100, password spray.** It correlates failed logons and fires when four or more come from the same source IP against different usernames inside ten minutes. The "same attacker, many accounts, low volume" shape is exactly what the default aggregate cannot see.

**100110, honey account.** It fires on any failed logon against `svc_backup`. Because the account is never used legitimately, a single hit is enough, so no frequency threshold is needed.

![The two custom rules in the Wazuh rule editor](images/08-custom-rules-xml.png)
*The two custom rules in `local_rules.xml`.*

```xml
<rule id="100100" level="12" frequency="4" timeframe="600">
  <if_matched_sid>60122</if_matched_sid>
  <field name="win.eventdata.logonType">^3$</field>
  <same_field>win.eventdata.ipAddress</same_field>
  <not_same_field>win.eventdata.targetUserName</not_same_field>
  <description>Password spray detected: 4+ failed network logons from one source IP to different accounts within 10 minutes</description>
  <mitre>
    <id>T1110.003</id>
  </mitre>
</rule>

<rule id="100110" level="12">
  <if_sid>60122</if_sid>
  <field name="win.eventdata.targetUserName">^svc_backup$</field>
  <description>Honey account touched: failed logon to unused service account svc_backup</description>
  <mitre>
    <id>T1110</id>
  </mitre>
</rule>
```

Rerunning the same slow spray with these rules loaded raised a level-12 spray alert and a level-12 honey-account alert. The identical attack the defaults had scored at level 5 was now two high-severity alerts.

![Both custom rules firing at level 12](images/09-custom-alerts.png)
*The same slow spray, now caught: a level-12 "Password spray detected" alert and a level-12 "Honey account touched" alert.*

## Tuning out false positives

A rule that fires on real attacks is only half the job. If it also alarms on ordinary mistakes, analysts learn to ignore it, and then it misses the real thing too.

To test for that I ran a normal-day scenario: four different users each mistyping their password once, at a keyboard. Rule 100100 false-positived. The reason is that interactive logons carry no real source address, so Windows records the IP as `-`, and four users failing from `-` looked identical to a spray from a single host.

The fix was to scope the rule to the kind of logon a spray actually uses. Keyboard logins are logon type 2; the SMB spray is logon type 3. Adding one `logonType` condition (shown in the rule above) made 100100 ignore keyboard fumbles while still catching the network attack. I re-ran both tests to confirm: the typos went silent, the spray still fired.

![Rule 100100 before and after tuning](images/10-tuning.png)
*Rule 100100 over the session: the 15:58 alert is the false positive from keyboard typos. After adding the logon-type condition, the repeated typos raised nothing, while the real network spray still fired (16:08).*

## Results

| Test | MITRE ATT&CK | Default rules | After custom rules |
| --- | --- | --- | --- |
| Slow password spray | T1110.003 | Missed, only level-5 events | Caught by 100100, level 12 |
| Fast brute force | T1110.001 | Caught by 60204, level 10 | Already covered |
| Honey account touched | T1110 | Missed, only level-5 events | Caught by 100110, level 12 |
| Normal-day typos | none (benign) | n/a | Correctly ignored after tuning |

## Notes and findings

A couple of things I ran into that are worth recording, because they are the kind of detail you only meet by actually building it:

- **Windows Server 2025 ships an SMB authentication rate limiter turned on by default**, a short delay applied after each failed logon. It partially blunted the spray on its own before I had written any detection, which is a useful real-world point: the newest Windows has some built-in mitigation. I disabled it in the lab so I could study the raw attack and the detection logic.
- **NetExec 1.3.0 reuses a single TCP connection across a user list**, and Server 2025 drops that connection after the first failed authentication. Running one authentication attempt per connection is the reliable way to carry out the spray against it.

## Next steps

- Add Sysmon to both Windows hosts for richer process and network telemetry, and write detections against process-creation events, not just authentication logs.
- Extend the attack set to other Active Directory techniques (Kerberoasting, AS-REP roasting, DCSync) and build a detection for each.
- Replace the manual normal-day test with a small script that generates benign background noise, so the false-positive rate can be measured rather than eyeballed.
- Forward high-severity alerts to a notification channel and measure time-to-alert.

## Repository layout

```
.
├── rules/
│   └── local_rules.xml       # the two custom Wazuh rules (100100 spray, 100110 honey account)
├── scripts/
│   ├── create-users.ps1      # builds the AD users, groups and honey account on DC01
│   └── enable-auditing.ps1   # turns on failed-logon auditing on the Windows hosts
├── attack/
│   ├── slow_spray.sh         # Attack A: slow password spray
│   └── fast_bruteforce.sh    # Attack B: fast brute force
├── wordlists/
│   ├── users.txt
│   └── passwords.txt
└── images/                   # architecture diagram and screenshots
```

To reproduce: run `scripts/create-users.ps1` and `scripts/enable-auditing.ps1` on the domain, install the Wazuh agents on DC01 and CLIENT01, append `rules/local_rules.xml` to the manager's rules and restart it, then run the scripts in `attack/` from the Kali host. No credentials are stored in the repository: the deliberately weak lab password is passed to `create-users.ps1` and `slow_spray.sh` at runtime.

## Tools used

Windows Server 2025, Windows 10, Ubuntu Server 24.04, Wazuh 4.14, Kali Linux, NetExec, Oracle VirtualBox, MITRE ATT&CK.
