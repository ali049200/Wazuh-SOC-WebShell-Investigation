# Wazuh SOC Home Lab — Detection, Investigation & Triage

An isolated, authorized lab simulating a web shell intrusion, monitored with Wazuh and pfSense.

## Summary

A suspicious PHP file appeared on the DMZ web server, followed by blocked probes toward the Windows host, repeated failed logons, SSH-associated logon activity, an encoded PowerShell persistence attempt, and an HTTP `cmd` request. **Assessment:** High severity, true positive for suspicious activity, escalate to Tier 2.

## Network architecture

```mermaid
flowchart LR
    subgraph WAN
        K["Kali test host\n192.168.193.131\n(source attribution unconfirmed)"]
    end
    P{"pfSense firewall"}
    subgraph DMZ
        W["webserver1\n192.168.176.10\nWazuh Agent 002"]
    end
    subgraph LAN
        H["windows_host\n10.10.10.2\nWazuh Agent 001"]
        S["Wazuh Server\n10.10.10.100"]
    end
    K --> P
    P --> W
    P --> H
    P --> S
```

| Asset | Zone | Address | Role |
|---|---|---:|---|
| Kali | WAN | `192.168.193.131` | Simulation source |
| webserver1 | DMZ | `192.168.176.10` | Linux web server; Wazuh Agent 002 |
| windows_host | LAN | `10.10.10.2` | Windows endpoint; Wazuh Agent 001 |
| Wazuh Server | LAN | `10.10.10.100` | SIEM manager and dashboard |
| pfSense | Network boundary | See screenshots | Firewall and segmentation |

The attack notes reference `192.168.193.134` as the web-shell URL host. The supplied material does not conclusively identify whether this is the pfSense WAN address or a port-forward destination, so it is not assigned to a specific asset here.

## Evidence and timeline

The raw Wazuh export contains 85 events from the supplied investigation window. The export timestamps are shown in Cairo local time (`UTC+02:00`); the incident report uses UTC. Convert consistently when comparing the two sources.

Selected events from the report/export include:

| Time (UTC) | Asset | Rule | Finding |
|---|---|---:|---|
| 16:50:15 | webserver1 | 554 | New file detected at the web upload path |
| 16:50:32–16:50:50 | wazuh-server | 100201 | Firewall denied multiple connections from DMZ toward Windows |
| 16:50:47 | wazuh-server | 100202 | Port-scan pattern detected |
| 16:54:07 | windows_host | 60122 ×6 | Six failed logon events in a burst |
| Around 16:54 | windows_host | 100402 | Correlated service-logon alert following failed logons |
| 16:55:26.887 | windows_host | 100501 | Persistence attempt 1: encoded PowerShell registering `WinUpdateHelper` (alert 16:55:32.831) |
| 16:56:25.401 | windows_host | 92032 | Persistence attempt 2: `schtasks /Create` for `WinUpdateHelper` |
| 16:57:18.544 | webserver1 | 31101 | Web 4xx alert (HTTP 404): `cmd` query with SSH command text sent to misspelled `/uploads/updaes102.php` |
| 16:57:18.588 | webserver1 | 31301 | Nginx error: `Primary script unknown` for the same request (credential redacted) |
| 16:58:02.848 | windows_host | 92052 | `sshd-session.exe` started `cmd.exe` (PID 13912) for the discovery command |
| 16:58:03.043 | windows_host | 92032 | Same discovery command as in the 16:57 web request (PID 28632) |
| 16:58:25.217 | windows_host | 92052 | `sshd-session.exe` started `cmd.exe` (PID 27636) for the `ps_test.txt` command |
| 16:55–16:58 | windows_host | 60106 / 60200 / 92052 / 92032 / 92213 | Repeated logon, command, and related endpoint telemetry |

See [`evidence/wazuh/wazuh-events-export.csv`](evidence/wazuh/wazuh-events-export.csv) for the raw export and [`report/SOC_T1_Incident_Report.docx`](report/SOC_T1_Incident_Report.docx) for the T1 report.

## MITRE ATT&CK mapping

| Stage | Technique | Evidence | Status |
|---|---|---|---|
| Web shell placement | T1505.003 Web Shell | Rule 554, file hash lookup | File observed |
| Reconnaissance | T1046 Network Service Discovery | Rules 100201, 100202 | Observed, connections denied |
| Failed logons | T1110 Brute Force (candidate) | Rule 60122 ×6, Rule 100402 | Repeated failed logon attempts |
| Remote access | T1021.004 SSH | SSH-associated logon events | From `webserver1` (high confidence, inferred) |
| Execution | T1059.001 PowerShell | Rule 100501 | Observed |
| Obfuscation | T1027.010 Command Obfuscation | Encoded command | Observed |
| Persistence | T1053.005 Scheduled Task | Encoded PowerShell, then `schtasks` | Attempted twice |

## Detection gap

No dedicated web shell rule existed during the investigation; the suspicious query was found by reviewing the raw log. Adding one is a recommended follow-up.

## SSH source assessment

**High confidence (inferred from the event sequence, no direct source-IP record):** the SSH activity was launched from `webserver1` (`192.168.176.10`) through the web shell, controlled from `192.168.193.131`.

- Sequence (UTC): web shell file 16:50:15, port scan 16:50:32, failed logons 16:54:07, successful logon activity afterwards, then the request below.
- The 16:57 request from `192.168.193.131` carries an SSH command for `labtarget@10.10.10.2`, showing the method the operator was using.
- At 16:58:03 Windows ran the same discovery command embedded in that request (`whoami; hostname; $env:USERPROFILE; Get-Process ...`), less than a minute later. This strongly supports a link to the web requester (inferred; no correctly addressed request is preserved).
- Sysmon shows `sshd-session.exe` starting `cmd.exe` for both that command and the 16:58:25 `ps_test.txt` command, so both arrived over SSH (observed).
- A web shell file was created on `webserver1`, which then probed `10.10.10.2`, and the firewall allows it to reach TCP/22.
- That request used a misspelled path and ran after the earlier logons, so it did not cause them.

Confirmation needs the Windows OpenSSH log (source IP) or earlier `access.log` requests to `updates102.php`.

## Escalation to Tier 2

Two attempts to create the scheduled task `WinUpdateHelper` were observed (16:55:26 and 16:56:25 UTC). Success is not confirmed from the SIEM data. Please verify the task, `C:\Users\Public\svc_init.log`, and Security Event ID 4698 on the host.

## Limitations

- File creation and the VirusTotal match do not prove the PHP file executed.
- The HTTP 404 comes from the incident report; the `access.log` line is not in this repository. Rule 31101 covers any 4xx status.
- The `cmd` text shows what was requested, not that this request ran. The later matching Windows command is a correlation, not a record of the delivery path.
- The source IP of the SSH logon is not recorded in the evidence (see the assessment above).
- Neither attempt is confirmed to have created `WinUpdateHelper`.

## More

- [Project details](docs/project-details.md): objectives, firewall policy, rules, false positives, threat intelligence
- [Incident report](report/SOC_T1_Incident_Report.docx)
- [Attacker-perspective reconstruction](docs/attacker-perspective-reconstruction.md)
- [Security findings](Security_Findings/Security_Weaknesses.md)
- [Sysmon event excerpts](evidence/wazuh/sysmon-excerpts.md)
- [Evidence manifest](evidence/MANIFEST.md)
