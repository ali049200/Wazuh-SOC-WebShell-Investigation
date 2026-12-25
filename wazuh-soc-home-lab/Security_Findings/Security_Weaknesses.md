# Security Weaknesses & Detection Gaps

## Scope and assessment method

This document records security weaknesses and monitoring gaps identified during the authorized Wazuh home-lab review. It distinguishes confirmed configuration observations from items that still require validation. A suspicious event is not automatically proof of an exploitable vulnerability.

**Environment:** pfSense, Linux web server (`192.168.176.10`), Windows endpoint (`10.10.10.2`), and Wazuh.

## Findings summary

| ID | Finding | Category | Initial priority | Status |
|---|---|---|---|---|
| SF-01 | DMZ-to-LAN SSH allowance to `10.10.10.2` | Firewall misconfiguration | High | Observed in supplied pfSense rule evidence; remediation required |
| SF-02 | SSH service exposed on Windows endpoint `10.10.10.2` | Service exposure | Medium | SSH activity is present; confirm listener state and intended access scope |
| SF-03 | PHP file present under the web upload directory | Web application security | High if script execution/upload is confirmed | Suspicious file observed; exploitability not yet proven |
| SF-04 | No dedicated Wazuh rule for suspicious HTTP `cmd` query parameters | Detection coverage gap | Medium | Gap observed during the investigation |

Priorities are initial lab-assessment ratings, not a formal CVSS score.

---

## SF-01 — Overly permissive DMZ-to-LAN SSH firewall rule

**Category:** Firewall misconfiguration  
**Initial priority:** High  
**Status:** Confirmed by the supplied pfSense rule screenshot

### Observation

The supplied pfSense DMZ policy includes an allowance from the DMZ web server (`192.168.176.10`) to the Windows endpoint (`10.10.10.2`) over TCP/22. This creates an SSH path from a less-trusted server segment into the LAN.

### Security impact

If the web server is compromised, the permitted path can increase the opportunity for lateral movement toward the Windows endpoint. The rule weakens the intended separation between DMZ and LAN.

### Evidence to attach

- Screenshot of the pfSense DMZ rules showing the source, destination, protocol, and destination port.
- If available, a screenshot of the corresponding firewall log entry.

Evidence: [`01-pfsense-dmz-ssh-allow-rule.webp`](Screenshots/01-pfsense-dmz-ssh-allow-rule.webp) (user-supplied screenshot); supporting interface context: [`pfsense-dmz.png`](../evidence/firewall/pfsense-dmz.png).

### Recommendation

Remove the temporary DMZ-to-LAN SSH allowance unless there is a documented business requirement. If SSH administration is required, permit it only from a dedicated management network or approved jump host, and restrict source addresses to the minimum necessary.

---

## SF-02 — SSH service exposure on Windows endpoint `10.10.10.2`

**Category:** Service exposure / host hardening  
**Initial priority:** Medium  
**Status:** The supplied Windows screenshot confirms that the `sshd` service was `Running` at capture time. Network listener/reachability scope and intended access still require validation.

### Observation

The investigation contains Windows OpenSSH-associated logon activity for the endpoint `10.10.10.2`. Combined with the DMZ-to-LAN TCP/22 allowance documented in SF-01, this indicates an SSH access path was available during the lab exercise.

The available evidence does not, by itself, establish that SSH was exposed to every network or that the service should never be enabled. The concern is unnecessary or overly broad reachability.

### Security impact

An SSH service reachable from an untrusted or compromised segment increases the endpoint's remote-access attack surface and may enable unauthorized access if authentication or account controls are weak.

### Evidence to attach

- [`02-windows-ssh-service-status.webp`](Screenshots/02-windows-ssh-service-status.webp) confirms the OpenSSH service state was `Running`; it does not independently prove which interfaces or networks can reach it.
- Screenshot of the Windows OpenSSH configuration relevant to authentication and access restrictions, with usernames or sensitive values redacted.
- Screenshot of the pfSense rule that permits TCP/22 (also relevant to SF-01).

### Recommendation

Disable OpenSSH if it is not required. If required, restrict inbound access to approved management sources, use key-based authentication where practical, disable password authentication when operationally feasible, and monitor successful and failed SSH logons.

---

## SF-03 — PHP file located in the web application's upload directory

**Category:** Web application security  
**Initial priority:** High if upload bypass or server-side execution is confirmed  
**Status:** Suspicious PHP file creation is observed; the underlying application weakness and execution capability are not yet proven.

### Observation

Wazuh recorded creation of `updates102.php` under `/var/www/html/uploads/`. A later HTTP request targeted a similarly named but misspelled path and returned HTTP 404. The current evidence does not prove that the request executed PHP or that an unauthenticated user could upload arbitrary PHP files.

### Security impact

If the application accepts executable server-side files in a web-accessible upload directory and the web server executes them, an attacker may be able to run code with the web-server account's privileges.

### Evidence to attach

- Screenshot of the upload-directory listing showing file names, ownership, and permissions (avoid displaying file contents or secrets).
- Screenshot of the application's upload validation settings or relevant source-code validation logic.
- Screenshot of the web-server configuration showing whether script execution is disabled in the upload directory.
- Relevant Wazuh file-creation alert.

### Recommendation

Validate file type using server-side allowlists and content checks; generate server-side filenames; store uploads outside the web root where possible; and disable script execution in upload directories. Review permissions so the web application cannot write to executable application directories.

### Validation still required

Confirm whether the application permits a controlled, harmless test upload of a server-side script and whether the server can execute scripts from the upload directory. Do not infer successful execution from file creation alone.

---

## SF-04 — Missing dedicated detection for suspicious HTTP `cmd` query parameters

**Category:** SIEM detection coverage gap  
**Initial priority:** Medium  
**Status:** Observed during raw Nginx log review

### Observation

The Nginx request containing a `cmd` query parameter and shell/SSH-related content generated a generic web-server error alert (Wazuh Rule 31101). The investigation identified the suspicious query content by manually reviewing the raw access log; there was no dedicated custom Wazuh rule to classify this pattern as possible web-shell-related activity.

The observed request targeted `/uploads/updaes102.php` and returned HTTP 404. See [Limitations](../README.md#limitations).

### Security impact

Suspicious web-shell-related requests may be missed or blended into generic HTTP error alerts, increasing investigation time and the chance that meaningful activity is overlooked.

### Evidence to attach

- Screenshot of the relevant Nginx access-log entry, with unrelated client data redacted.
- Screenshot of the corresponding generic Wazuh Rule 31101 alert.
- Screenshot of the Wazuh custom rules list showing that no dedicated rule currently covers this detection use case.

### Recommendation

Create and test a custom Wazuh detection for suspicious command-like content in HTTP query strings, including `cmd` parameters, and correlate it with request path, HTTP method, response status, source, and server-side process/file telemetry. Tune the rule against benign traffic to reduce false positives. Treat a match as an investigation lead, not proof of code execution.

---

## Evidence collection checklist

See [`Screenshots/README.md`](Screenshots/README.md) for the screenshot naming convention and capture checklist.

## Overall assessment

The clearest confirmed weakness in the supplied configuration evidence is the DMZ-to-LAN SSH allowance. The SSH service exposure and web upload behavior need host/application validation before they can be described as fully confirmed vulnerabilities. The lack of a dedicated Wazuh detection for suspicious HTTP `cmd` query parameters is a documented monitoring gap from the investigation.

The recommended remediation order is:

1. Remove or tightly restrict the DMZ-to-LAN SSH rule.
2. Confirm whether SSH is required on `10.10.10.2` and restrict its reachability.
3. Validate upload handling and ensure uploaded content cannot execute as server-side code.
4. Add and test dedicated HTTP query-string detection in Wazuh.
