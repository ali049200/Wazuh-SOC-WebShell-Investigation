# Project Validation Summary

This document records what was checked in the supplied lab evidence and what remains unverified. A listed limitation is not a claim that the corresponding control failed.

## Validated from the included project artifacts

- [x] The repository contains the Wazuh event export with 85 records.
- [x] The incident report and README use UTC for the incident timeline; the CSV timestamps are Cairo local time (`UTC+02:00`).
- [x] The README, incident report, and attacker-perspective reconstruction consistently describe the scheduled-task action as attempted, not confirmed successful.
- [x] The suspicious HTTP request is documented as a GET to the misspelled path `/uploads/updaes102.php`; Rule 31301 records `Primary script unknown`.
- [x] Document the misspelled request as HTTP 404 (Not Found), as recorded in the incident report.
- [x] The successful SSH source IP is not asserted; the available event export does not establish it.
- [x] Rule 100202, Rule 100402, and Rule 100501 are represented in the supplied event export and supporting dashboard screenshots.
- [x] Rule 100401 absence explained: Rule 100402 fired instead for this burst (same trigger, tighter condition).
- [x] SHA-256 checksums in `evidence/MANIFEST.md` were checked against the included evidence files.
- [x] The lab account namespace was anonymized as `LAB\labtarget` in the public-facing report and documentation.
- [x] The archive contains no VM disk images, installer images, `client.keys`, private-key files, or environment files.

## Known evidence limitations

- The Windows Security/OpenSSH event fields needed to attribute the successful SSH session to a source IP are not included.
- The supplied evidence does not confirm whether `WinUpdateHelper` was registered or whether `C:\Users\Public\svc_init.log` was created.
- The PHP file itself is not included; its creation and reported hash are documented, but execution is not established.
- See [Limitations](../README.md#limitations) for the HTTP status and execution caveats.
- The new Rule 31301 alert contains SSH-related command text in the query string (including an `SSH_ASKPASS` pattern), but does not prove PHP executed the command or that it caused the Windows events.
- The original query exposed a plaintext lab credential; the public raw-alert copy redacts it. Never publish the unredacted alert.
- The exact role of `192.168.193.134` in the web-shell URL path is not conclusively established by the included configuration evidence.
- Rule 100401 did not appear because Rule 100402 superseded it for this burst (tighter condition on the same trigger), confirmed by cross-checking both rule definitions. No manager-side validation needed.
- Exact software versions and full configuration exports were not available for every lab component.

## Validation guidance

For any future retest, preserve the original Windows Security/OpenSSH events, Task Scheduler operational events, Nginx access/error logs, pfSense firewall/NAT logs, and raw Wazuh JSON alerts. Record timestamps with timezone information and keep conclusions limited to what those records demonstrate.
