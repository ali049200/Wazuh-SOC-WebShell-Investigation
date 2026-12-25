# Threat Intelligence: PHP file hash lookup

## Source evidence

A supplied VirusTotal screenshot shows a lookup for the following SHA-256:

`ac5b099b97c6536012276c5e61c50d4f4fe6fd606bd861c5c15f769153452e68`

| Field | Screenshot value |
|---|---|
| File name | `01_script_php_extension_no_permitida.php` |
| File size | 31 B |
| Detection ratio | 24 / 61 security vendors |
| Popular threat label | `trojan.webshell/webshell` |
| Threat category | Trojan |
| Family labels | `webshell`, `webshell`, `common` |
| Last analysis shown | 14 days ago (relative to the screenshot capture) |

Screenshot: [`evidence/threat-intelligence/virustotal-php-webshell-hash-result.webp`](../evidence/threat-intelligence/virustotal-php-webshell-hash-result.webp)

## Assessment and limitations

The screenshot is meaningful threat-intelligence corroboration: 24 of 61 engines flagged the hash, and the displayed popular label identifies it as a PHP webshell. It supports treating the file as suspicious/malicious for triage.

This result does **not** prove that the file was executed, that it was reachable, or that it caused the later Windows activity. A VirusTotal detection ratio is an aggregation of vendor verdicts, not proof of execution or impact.

The incident report separately identifies `/var/www/html/uploads/updates102.php` and records these hashes:

| Algorithm | Value |
|---|---|
| MD5 | `fc023fcacb27a7ad72d605c4e300b389` |
| SHA-1 | `f16d1122d450c92e85174c1984c70c2d6e4bdeb3` |
| SHA-256 | `ac5b099b97c6536012276c5e61c50d4f4fe6fd606bd861c5c15f769153452e68` |

**The SHA-256 in the incident report exactly matches the SHA-256 searched in the VirusTotal screenshot.** Therefore, the reputation result is attributable to the report's `updates102.php` IOC by hash, even though VirusTotal displays a different filename (`01_script_php_extension_no_permitida.php`). The screenshot also displays 31 B, consistent with the report's 31-byte file size. The hash match, rather than the filename or size, is the decisive link between the records.

## Assessment and remaining validation

This is strong external reputation corroboration for the PHP file. It does not, by itself, prove that the file executed, was accessed by an attacker, or caused the subsequent Windows activity. Those conclusions require host and web-server telemetry.

1. If the original PHP file is still available, preserve it and independently recalculate its hashes to validate the report's recorded values.
2. Preserve the web-server path, timestamps, ownership, and relevant Nginx/access/error logs.
3. Keep the VirusTotal result as external reputation context, separate from host telemetry proving file creation or execution.
