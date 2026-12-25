# Wazuh SOC Web Shell Investigation

Detection, triage and investigation of a simulated web shell intrusion in an isolated, authorized home lab using **Wazuh**, **pfSense**, a Linux web server (DMZ) and a Windows endpoint (LAN).

## Key observations

| Stage | What the evidence shows | Not confirmed |
|---|---|---|
| Web shell artifact | `updates102.php` created in the web upload directory; hash flagged 24/61 on VirusTotal | Upload method and execution |
| Reconnaissance | Denied multi-port connections from the DMZ web server to Windows | |
| Windows access | Failed logons followed by SSH-associated logon activity | Source IP and link to the web shell |
| Persistence | Encoded PowerShell attempting to register `WinUpdateHelper` | Successful registration |
| Follow-up request | `cmd` query sent to a misspelled path (HTTP 404) | Command execution |

## Skills demonstrated

- Centralizing Windows, Linux and firewall telemetry in Wazuh
- Custom Wazuh detection rules and alert correlation
- Timeline reconstruction, false-positive review and MITRE ATT&CK mapping
- Identifying detection gaps and recommending remediation

## Documentation

- [Full project write-up](wazuh-soc-home-lab/README.md)
- [Tier 1 incident report](wazuh-soc-home-lab/report/SOC_T1_Incident_Report.docx)
- [Attacker-perspective reconstruction](wazuh-soc-home-lab/docs/attacker-perspective-reconstruction.md)
- [Security weaknesses and detection gaps](wazuh-soc-home-lab/Security_Findings/Security_Weaknesses.md)
- [Wazuh custom rules](wazuh-soc-home-lab/rules/README.md)
- [Evidence and hash manifest](wazuh-soc-home-lab/evidence/MANIFEST.md)

> This is a learning lab, not a real-world victim environment.
