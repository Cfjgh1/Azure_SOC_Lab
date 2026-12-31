# Investigation: A Simulated Multi-Stage Attack (Incidents #127-#141)

| | |
|---|---|
| **Date** | 2026-12-31, 22:07-22:44 UTC |
| **Scenario** | Attacks on the domain controller from outside, then activity on an already compromised workstation |
| **Attacker** | `10.1.0.4` (`ATK-Kali-VM`, `Attack-VNET`) |
| **Targets** | `SOC-WIN-VM1` (domain controller, `10.0.0.4`) and `SOC-WIN10-VM` (workstation, `10.0.0.5`) |
| **Result** | Every step was detected. 12 of the 13 custom rules fired |
| **Response** | Kali was blocked automatically about 11 minutes after the scan began, and blocked again when it attacked a second time |
| **Disposition** | Authorized test. #127 and #128 were false positives, and #129 and #131 mix false and real alerts |

## Summary

I ran a two-stage attack simulation against the lab to see what Microsoft Sentinel would catch, how quickly, and
whether the automatic response would hold up. Every step raised an alert, and the playbook cut off the attacking VM with
no analyst involved.

It also showed three weaknesses. The block came long after the first attack had finished, the 15 incidents were never linked into
one story, and normal Windows activity raised false positives that hid two real alerts. The false positives are now fixed.

**What this is not:** the stages are separate scripted tests, not a real compromise. The password attacks used accounts
that don't exist, so Kali never got in. Stage 2 *assumes* an attacker already controls the workstation, and its
commands were run through Azure.

## Attack Story

![Timeline of each attack step and when it was detected](images/multi-stage-timeline.png)

*Each line runs from the activity to its incident, or to its alert where the alert joined an open incident.*

### Stage 1: attacks from Kali

| Time (UTC) | Activity | MITRE ATT&CK | Evidence | Incident | Delay |
|---|---|---|---|---|---|
| 22:07:20 | Port scan of the domain controller | T1046 | 988 different ports refused in 4 seconds (5152, 5157) | #130 | 11m 18s |
| 22:07:26 | Six logons for one account | T1110 | 6 failures (4625) from workstation `KALI` | #132 | 11m 32s |
| 22:07:26 | One logon each for 12 accounts | T1110.003 | 12 failures (4625), a different account each time | #133 | 16m 26s |

### Stage 2: activity on the workstation

| Time (UTC) | Activity | MITRE ATT&CK | Evidence | Incident | Delay |
|---|---|---|---|---|---|
| 22:20:02 | Service installed | T1543.003 | 7045, 4697 | #129 | 8m 29s |
| 22:20:04 | Scheduled task that runs PowerShell | T1053.005 | 4698 | #135 | 8m 39s |
| 22:20:05 | New local user made an administrator | T1098 | 4720, then 4732 | #134 | 8m 38s |
| 22:20:05 | Encoded PowerShell command | T1059.001 | 4688 with `-EncodedCommand` | #136 | 8m 49s |
| 22:20:33 | PowerShell opened `lsass.exe` | T1003.001 | Sysmon 10, access `0x1010` | #131 | 8m 07s |
| 22:21:06 | Firewall profile turned off | T1562.004 | 4950 | #137 | 7m 48s |
| 22:21:51 | Scan of the domain controller | T1046 | 150 ports in 23 seconds (5156), seen from both ends | #138, #139 | 11m 52s |
| 22:22:45 | RC4 service tickets requested (run on the domain controller) | T1558.003 | 3 requests (4769), encryption `0x17` | #140 | 11m 22s |

## Investigation

**Did Kali get in?** The logs show no sign of it. All 24 logon events from `10.1.0.4` or workstation `KALI` during the
session were failures, with sub-status `0xC0000064`: the username does not exist. There were no successful logons.

```kql
SecurityEvent
| where IpAddress == "10.1.0.4" or WorkstationName =~ "KALI"
| summarize Count=count(), Accounts=dcount(Account), First=min(TimeGenerated), Last=max(TimeGenerated)
    by EventID, Status, SubStatus
```

**How are the brute force and the spray told apart?** Both came from the same address within one second. The brute
force is many failures for one account, and the spray is one failure each for many accounts, so each has its own rule.

**What did the internal scan show?** It raised two incidents: #138 on the workstation that sent it and #139 on the
domain controller that received it. Together they give both the source and the target. PowerShell made all 150
connections, which is not something it normally does.

**What would a real responder do next?** Isolate `SOC-WIN10-VM`, disable the new administrator account, reset the
credentials used on that machine, and check which service accounts had tickets requested for them.

## Response

| Time (UTC) | Event |
|---|---|
| 22:16:24 | Kali can reach the domain controller on ports 445, 389 and 88 |
| 22:18:47 | The playbook writes the block rule to both Windows NSGs, nine seconds after incident #130 was created |
| 22:19:17 | The same three ports are blocked from Kali |
| 22:28:26 | I remove the block by hand to test what happens next |
| 22:28:53 | Kali can connect again and repeats the brute force |
| 22:38:48 | The new alert joins incident #132, which is still open |
| 22:40:00 | The playbook blocks Kali again |
| 22:40:33 | The three ports are blocked from Kali |
| 22:43:51 | Incident #141, *Security Control Tampering*, reports that someone removed the block |

Two results matter most here:

- **Re-blocking works.** The playbook used to run only when an incident was created, so an attacker who came back while
  the incident was open would not have been blocked again. It now also runs when an alert joins one.
- **Removing a defence is itself detected.** The tampering rule ignores the playbook's own changes but reported mine.

The workstation was not blocked for its internal scan. Lab addresses are protected so that automation can't cut the
domain controller off from its own network.

## False Positives

Incidents #127 and #128 were created before any stage 2 activity, for events from before the attack began. I checked them
the same way as the others.

| Alert | What happened | Verdict |
|---|---|---|
| LSASS Credential Access (#127) | `WmiPrvSE.exe`, the Windows WMI host, opened `lsass.exe` shortly after startup | Benign |
| LSASS Credential Access (#131, first alert) | `wininit.exe` and `csrss.exe` opened `lsass.exe` while Windows was starting | Benign |
| New Windows Service Installed (#128, and #129, first alert) | A Microsoft Defender update reinstalled its driver, `KslD` | Benign |

**Why it matters.** On the workstation, the false alerts opened incidents #129 and #131 first. The real service install
and the real LSASS access then joined them as second alerts. An analyst who closed those incidents as noise would have
missed both.

**Cause.** The LSASS rule already excluded `wininit.exe`, but the comparison was case-sensitive: the rule said `System32` and
Windows logged `system32`. The other processes had never been excluded.

**Fix.** The comparison now ignores case, and the new exclusions are narrow. The WMI host is ignored only with that exact
access level and account, and the Defender driver only when both its name and path match. Run over the same logs, the new rules drop
all six benign events and keep both real ones.

## What This Showed

1. **Detection worked, but prevention did not.** Stage 1 took 8 seconds and the block took 11 minutes. Automatic blocking
   limits what an attacker can do next. It would not have stopped this scan or these logon attempts.
2. **Most of the delay is scheduling.** Stage 2 events reached Sentinel within about a minute. The rest of the 8 to 12 minutes was the
   wait for the next rule run and the margin Sentinel adds for late logs.
3. **Nothing joined the dots.** The activity produced separate incidents, and Sentinel's built-in Fusion rule did not
   combine them. An analyst had to connect them by host and time.
4. **Logs are late after a long shutdown.** The first logs arrived 18 to 20 minutes after the VMs came up. The agent log
   showed it working through three days of missed upload slots first. The rules look back two hours, so late events are still checked.

## Limitations

- The tests are harmless versions of each technique. A careful attacker would be slower and quieter.
- *Successful RDP Logon Detected* is the one rule that did not fire. It needs an interactive logon, which was not part
  of this test.
- One run shows that the detections work, not how reliable they are over time.

## Next Steps

1. Add a rule that raises a single incident when several of these alerts hit the same host within an hour.
2. Try near-real-time rules for brute force and scanning to shorten the 11-minute delay.
3. Watch for more false positives after Windows and Defender updates.

## Evidence

Exported from the workspace, because its logs are deleted after 30 days:

- [`key-events.csv`](evidence/multi-stage-2026-12-31/key-events.csv): the events behind each step
- [`alerts-and-incidents.csv`](evidence/multi-stage-2026-12-31/alerts-and-incidents.csv): every alert and its incident
- [`block-rule-changes.csv`](evidence/multi-stage-2026-12-31/block-rule-changes.csv): when the block was written and
  removed, and by what

## Reproducing This

1. Start the lab with `./scripts/Start-Lab.ps1 -IncludeKali` and wait until logs arrive (`./scripts/Test-LabHealth.ps1`).
2. Stage 1: run [`Invoke-KaliTests.sh`](../scripts/Invoke-KaliTests.sh) on Kali.
3. Stage 2: run [`Invoke-DetectionTests.ps1`](../scripts/Invoke-DetectionTests.ps1) on the workstation, then
   [`Invoke-CoverageTests.ps1`](../scripts/Invoke-CoverageTests.ps1) with `Lsass`, `Firewall` and `OutboundScan` there and
   `Kerberoast` on the domain controller.
4. Run `./scripts/Clear-AutoBlocks.ps1` and repeat the brute force to test re-blocking.
5. Finish with `./scripts/Stop-Lab.ps1`.
