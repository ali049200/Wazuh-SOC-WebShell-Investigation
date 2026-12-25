# Project details

[Back to the main write-up](../../README.md)

## Project objectives

- Centralize endpoint, Linux, and firewall telemetry in Wazuh.
- Detect suspicious file creation and denied network probing.
- Correlate Windows authentication and process telemetry.
- Detect encoded PowerShell and identify the persistence behavior it attempts.
- Identify HTTP web-shell command patterns through raw-log review and document missing dedicated detection coverage.
- Review high-severity alerts critically and document false positives.
- Escalate findings with evidence and explicit investigation limitations.

## Firewall policy and intentional misconfiguration

The supplied pfSense screenshots document the WAN, LAN, and DMZ rule sets. The lab intentionally included a DMZ-to-LAN SSH allowance to simulate a segmentation mistake and make the pivot path testable.

| Direction / interface | Source | Destination | Service | Interpretation |
|---|---|---|---|---|
| WAN | External/WAN side | Web server via port forward | TCP 80 | Web entry path shown in lab notes |
| DMZ | `192.168.176.10` | `10.10.10.100` | TCP 1514 | Wazuh agent telemetry |
| DMZ | `192.168.176.10` | DNS resolver | UDP 53 | DNS |
| DMZ | `192.168.176.10` | `10.10.10.2` | TCP 22 | **Intentional lab misconfiguration** |
| DMZ | `192.168.176.10` | `10.10.10.2` | Other probed ports | Denied, as reflected in firewall telemetry |

The table is a concise description of the supplied notes, not a replacement for the complete pfSense configuration export. Review the screenshots before treating every row as a complete rule definition.

### Firewall evidence

- [WAN rules](../evidence/firewall/pfsense-wan.png)
- [LAN rules](../evidence/firewall/pfsense-lan.png)
- [DMZ rules](../evidence/firewall/pfsense-dmz.png)

**Recommended remediation:** remove the temporary DMZ-to-LAN SSH allowance, restrict inter-zone traffic to explicitly required services, and periodically review temporary/debugging rules.

## Technology stack

- **SIEM:** Wazuh 4.x (the supplied alert indices use the `wazuh-alerts-4.x-*` naming convention)
- **Firewall:** pfSense
- **Windows telemetry:** Sysmon, Windows Security Events, OpenSSH
- **Linux telemetry:** Nginx, Linux audit, Wazuh agent/file monitoring
- **Analysis framework:** MITRE ATT&CK

Exact OS build numbers, Sysmon configuration version, and pfSense release were not included in the supplied project archive and should be added if available.

## Detection engineering

The repository includes two custom Wazuh rule files:


- [`rules/local_rules.xml`](../rules/local_rules.xml) — pfSense denied-connection/port-scan detection and authentication-failure correlation.
- [`rules/lab_rules.xml`](../rules/lab_rules.xml) — encoded PowerShell, suspicious PowerShell patterns, LOLBin invocation, and transfer/staging patterns.

| Rule ID | Level | Detection purpose | Observed in supplied incident export? |
|---|---:|---|---|
| 100201 | 5 | pfSense blocked connection | Yes |
| 100202 | 10 | Multiple blocked connections from one source within the configured window | Yes |
| 100300 | 12 | Repeated SSH authentication failures | No |
| 100401 | 10 | Repeated Windows logon failures | No — six Rule 60122 failures are present, but Rule 100402 (below) also matches on 60122 with a tighter condition (same-host service logon, rule 67024). For this burst, only the more specific rule fired; this is expected `if_sid` precedence, not a rule-loading gap |
| 100402 | 12 | Windows failed-logon/service-logon correlation | Yes |
| 100501 | 12 | PowerShell launched with an encoded-command flag | Yes |
| 100503 | 10 | Suspicious PowerShell download/evaluation pattern | No |
| 100504 | 10 | Suspicious LOLBin invocation with remote/script reference | No |
| 100505 | 9 | LOLBin transfer/decode or staging pattern | No |

Rules that did not trigger remain useful as **coverage rules**, but should not be described as detections that fired during this incident. Rule 100501 is mapped to T1059 in the supplied XML; the decoded behavior is also relevant to scheduled-task persistence (T1053.005) and obfuscation (T1027), as described in the incident report. These are behavioral mappings, not additional rule triggers.

## Triage lessons and false positives

- **`__PSScriptPolicyTest_*.ps1` / Rule 92213:** PowerShell policy-test files are normal policy-test files, not dropped malware. The PowerShell executions that created them remain part of the investigation.
- **`sdbinst.exe` / Rule 92058:** excluded from the incident narrative as a false positive/benign Windows compatibility activity, per the investigation review. It is not used as evidence for the verdict.
- **`ps_test.txt` / Rule 92032:** the command is harmless by itself; its timing and context suggest a test of command execution (inferred).
- **Rule 60200 wording:** the export labels an OpenSSH-associated Windows logon as “IIS NetworkCleartext Logon Success.” Treat this as a decoder/rule-label anomaly to validate, not proof that IIS was involved.

## Malware analysis and threat intelligence

The incident report records the file `/var/www/html/uploads/updates102.php` as a 31-byte PHP file and provides its MD5, SHA-1, and SHA-256. A supplied VirusTotal screenshot shows a lookup for the exact same SHA-256, displayed under the filename `01_script_php_extension_no_permitida.php`. **The SHA-256 values match exactly**, so the VirusTotal result can be associated with the report's `updates102.php` file by content hash even though the displayed filenames differ.

| IOC field | Value | Source / status |
|---|---|---|
| File path | `/var/www/html/uploads/updates102.php` | Incident report |
| File size | 31 bytes | Incident report; VirusTotal screenshot also displays 31 B |
| MD5 | `fc023fcacb27a7ad72d605c4e300b389` | Incident report |
| SHA-1 | `f16d1122d450c92e85174c1984c70c2d6e4bdeb3` | Incident report |
| SHA-256 | `ac5b099b97c6536012276c5e61c50d4f4fe6fd606bd861c5c15f769153452e68` | Incident report and exact VirusTotal lookup match |
| VirusTotal detection | **24 / 61** | Supplied VirusTotal screenshot |
| Popular threat label | `trojan.webshell/webshell` | Supplied VirusTotal screenshot |
| Threat category | Trojan | Supplied VirusTotal screenshot |

See [Threat Intelligence: PHP file hash lookup](threat-intelligence.md) and the [original VirusTotal screenshot](../evidence/threat-intelligence/virustotal-php-webshell-hash-result.webp). The reputation result supports classifying the file as malicious/suspicious for triage. The filename difference is retained as source context: VirusTotal displayed `01_script_php_extension_no_permitida.php`, while the incident report recorded the path `updates102.php`; the exact SHA-256 match is the basis for associating the two records.

### Wazuh alert screenshots

The six supplied Wazuh screenshots are preserved in [evidence/wazuh/alerts](../evidence/wazuh/alerts/README.md). They document the observed port-scan correlation (100202), Windows failed-logon correlation (100402), encoded PowerShell detection (100501), related endpoint events, and the 85-event investigation view. The screenshots are original captures; only their filenames and folder organization were changed.

The port-scan screenshot explicitly shows `192.168.176.10` as the source of denied connections to `10.10.10.2`. This corroborates the DMZ-to-Windows probing path. It does not independently establish that the successful SSH logon originated from that same IP; the successful-logon source-IP question remains open pending the relevant Windows/OpenSSH event fields.

## Repository layout

```text
wazuh-soc-home-lab/
├── README.md
├── architecture/
│   └── network-architecture.mmd
├── Security_Findings/
│   ├── Security_Weaknesses.md
│   └── Screenshots/
│       ├── README.md
│       ├── 01-pfsense-dmz-ssh-allow-rule.webp
│       └── 02-windows-ssh-service-status.webp
├── docs/
│   ├── attacker-perspective-reconstruction.md
│   ├── project-details.md
│   ├── threat-intelligence.md
│   └── validation-checklist.md
├── evidence/
│   ├── MANIFEST.md
│   ├── firewall/
│   ├── threat-intelligence/
│   └── wazuh/
│       ├── alerts/
│       │   └── README.md
│       ├── raw-alerts/
│       │   └── 2026-12-21-nginx-error-rule-31301-redacted.json
│       └── wazuh-events-export.csv
├── report/
│   └── SOC_T1_Incident_Report.docx
├── rules/
│   ├── README.md
│   ├── local_rules.xml
│   └── lab_rules.xml
```
