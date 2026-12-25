# Screenshot evidence checklist

Only genuine screenshots from the lab are included. Do not create mock screenshots or include credentials, private keys, tokens, or unrelated personal data. Redact sensitive values before publishing.

## Screenshots supplied

| Filename | What it demonstrates | Status |
|---|---|---|
| `01-pfsense-dmz-ssh-allow-rule.webp` | pfSense rule row: source `192.168.176.10`, destination `10.10.10.2`, TCP/22 | Supplied |
| `02-windows-ssh-service-status.webp` | Windows `sshd` / OpenSSH SSH Server service is `Running` | Supplied |

## Additional evidence / validation

| Item | Evidence needed | Current project evidence / status |
|---|---|---|
| Windows SSH access controls | OpenSSH authentication/access configuration and inbound firewall scope | Not captured in the new screenshots; do not infer these settings |
| Web upload directory | Directory listing and safe file metadata for `updates102.php` | Use the existing Wazuh file-creation telemetry; direct directory screenshot not supplied |
| Upload validation / execution controls | Application-side validation and Nginx/PHP execution restrictions for uploads | Pending direct configuration review |
| Suspicious HTTP request | Nginx access-log entry showing the `cmd` query and response status | Existing event export and incident report document the request and HTTP 404 |
| Generic Wazuh alert | Corresponding generic Rule 31101 alert | Existing Wazuh alert evidence and incident report; no new screenshot supplied |
| Custom-rule coverage | Current custom-rule configuration showing no dedicated rule for this use case | Review `rules/local_rules.xml` and `rules/lab_rules.xml`; this is configuration-based evidence, not a screenshot |

Existing firewall evidence is also available under `../../evidence/firewall/`, and Wazuh alert captures are under `../../evidence/wazuh/alerts/`.

A service shown as `Running` does not by itself prove network exposure. A file-creation alert does not prove that a PHP file executed. An HTTP 404 does not prove successful execution. Keep these distinctions in the findings document.
