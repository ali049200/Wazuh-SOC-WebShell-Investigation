# Wazuh custom rules reference

This folder contains the two custom rule files included in the supplied project archive. The XML detection logic is preserved; this document describes the rules and the observed results in the included 85-event export.

## `local_rules.xml`

| Rule ID | Purpose | Configuration | Observed in export |
|---|---|---|---|
| 100201 | Detect a pfSense blocked connection | Matches `pfsense-filterlog` block events | Yes — 17 events |
| 100202 | Correlate repeated blocked connections from one source | 15 matches within 120 seconds, same source IP | Yes — 1 event |
| 100300 | Detect repeated SSH authentication failures | 5 matches within 60 seconds, same source IP | No |
| 100402 | Correlate failed logons with service-logon activity | Uses Rule 60122 and Rule 67024 correlation | Yes — 1 event |

## `lab_rules.xml`

| Rule ID | Purpose | Observed in export |
|---|---|---|
| 100501 | Detect PowerShell launched with an encoded-command flag | Yes — 1 event |
| 100503 | Detect suspicious PowerShell download/evaluation patterns | No |
| 100504 | Detect suspicious LOLBin script or remote invocation | No |
| 100505 | Detect suspicious LOLBin transfer or staging patterns | No |

## Interpretation and validation notes

- A rule's presence in XML does not prove that it is deployed, loaded, or functioning on the Wazuh manager.
- “Not observed” means only that the rule ID does not appear in this supplied CSV export; it does not prove the rule can never trigger.
- Rule 100402 did fire once. Its alert indicates the configured correlation condition matched; it does not, by itself, identify the SSH source IP.
- Rule 100501 fired once at 16:55:32.831 UTC (18:55:32.831 Cairo local time). The incident report describes a scheduled-task registration attempt, not confirmed successful persistence.
- The Nginx request containing a suspicious `cmd` query generated generic Rule 31101; neither custom rule file contains a dedicated rule for that web-shell detection use case.

## Before deployment

Validate XML syntax, test rules against representative benign and suspicious logs, confirm the rules are loaded by the manager, and review false positives. Do not deploy untested rules to production.
