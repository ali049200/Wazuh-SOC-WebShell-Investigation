# Wazuh alert screenshot index

The following six original dashboard screenshots are included as visual supporting evidence. They are not substitutes for raw JSON alert exports.

| File | Evidence represented |
|---|---|
| `01-windows-logon-and-command-activity.png` | Windows logon and command-related event context |
| `02-windows-activity-and-webserver-errors.png` | Windows activity alongside web-server error telemetry |
| `03-encoded-powershell-and-logon-failures.png` | Encoded PowerShell alert and failed-logon context |
| `04-correlated-windows-failed-logons-rule-100402.png` | Custom Rule 100402 correlation alert |
| `05-pfsense-denied-connections-and-port-scan.png` | pfSense denied connections and Rule 100202 port-scan correlation |
| `06-wazuh-85-event-investigation-window.png` | Wazuh investigation view showing the 85-event window |

## Limitations

- The CSV export contains 85 events, but it does not include all raw event fields required to establish the source IP for the successful SSH-associated Windows logon.
- Rule 100401 is present in `rules/local_rules.xml` but absent from the export; Rule 100402 fired instead, as it matches the same six Rule 60122 failures with a tighter condition (same-host service logon). This is expected rule precedence, not a validation item.
- Rule 31101 is a generic web-server error alert. The suspicious query string was identified through raw-log review, not a dedicated web-shell rule.
- Dashboard screenshots provide context; retain raw JSON or original event records where available for deeper validation.


## Additional raw alert evidence

- `../raw-alerts/2026-12-21-nginx-error-rule-31301-redacted.json` — redacted Wazuh Rule 31301 alert from `/var/log/nginx/error.log`. It records `Primary script unknown` for the misspelled `/uploads/updaes102.php` request and includes the request source IP `192.168.193.131`.
- The original `cmd` query contained a plaintext lab credential. The public evidence copy intentionally redacts the command and credential; do not publish an unredacted export.
- The request text contains an `SSH_ASKPASS`-based SSH command pattern targeting `10.10.10.2`. This proves the command text was present in the logged HTTP request, not that PHP executed it or that SSH authentication succeeded.
- For what this alert does not show, see [Limitations](../../../README.md#limitations).
