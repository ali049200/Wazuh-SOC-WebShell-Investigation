# Attacker-Perspective Reconstruction

## Executive narrative

The activity is best presented as an attempted intrusion chain in the authorized lab: **web-shell artifact placement → network reconnaissance → repeated failed logon attempts against Windows → Windows command execution → attempted persistence/backdoor**. The final HTTP request exposed the source IP recorded by Nginx after the requester mistyped the PHP filename. This source IP is an infrastructure-level indicator, not a human identity.

This is an evidence-based reconstruction. It distinguishes what the telemetry records from the likely operator intent; it does not claim that every stage succeeded.

## Attack sequence

### 1. Web-shell placement on the Linux web server

At `16:50:15 UTC` on 21 December 2026, Wazuh Rule `554` recorded creation of `/var/www/html/uploads/updates102.php` on `webserver1` (`192.168.176.10`). The file was 31 bytes, owned by `www-data`, and its SHA-256 was associated with a VirusTotal result of 24/61. In the context of the later command-oriented HTTP request and the lab's test scenario, this is treated as the planted web-shell artifact. The archive does not contain the PHP file itself, so its exact contents and successful execution are not independently demonstrated by the preserved evidence.

### 2. Network reconnaissance from the web-server segment

At approximately `16:50:32–16:50:50 UTC`, pfSense recorded multiple denied connections from `192.168.176.10` to the Windows endpoint `10.10.10.2` across multiple ports. Rule `100202` classified the pattern as a possible port scan. From the operator's perspective, this is consistent with reconnaissance to identify reachable services before attempting access. The firewall records show denied probes; they do not mean those connections succeeded.

### 3. Repeated failed logon attempts against Windows

At `16:54:07.160–16:54:07.194 UTC`, Windows telemetry recorded six failed logons in a short burst, followed by service-logon activity correlated by Rule `100402`. The account activity is associated with `LAB\labtarget`; the supplied screenshot confirms that the Windows OpenSSH service was running at capture time. This sequence is consistent with password guessing followed by SSH-associated access. However, the supplied CSV does not contain the source IP for those Windows authentication events. Therefore, the evidence does not conclusively prove that the SSH attempts were issued through the PHP web shell or that their source was `192.168.176.10`.

### 4. Windows command execution and attempted backdoor / persistence

At `16:55:26.887 UTC` (alert `16:55:32.831`), Wazuh Rule `100501` recorded an encoded PowerShell process (PID `29164`, parent `cmd.exe` PID `16888`). The reviewed command content attempted to register a logon-triggered scheduled task named `WinUpdateHelper`. From the operator's perspective, this is consistent with an attempt to establish persistence (a backdoor-like mechanism) on the Windows endpoint. The available evidence proves the attempt was observed, but does not prove that task registration succeeded or that it executed later.

A second attempt followed at `16:56:25.401 UTC` (Rule `92032`): `cmd.exe` ran PowerShell to write `backdoor-check` to `C:\Users\Public\svc_init.log`, chained with `schtasks /Create /TN WinUpdateHelper /SC ONLOGON /F`. Neither result is confirmed.

### 5. Mistyped web-shell request exposes the logged source IP

At `16:57:18.544 UTC`, Wazuh recorded a generic Rule `31101` web-server 4xx alert for a GET request from `192.168.193.131` to `/uploads/updaes102.php?cmd=...`. The query contained SSH-related command text referring to `10.10.10.2`, including an `SSH_ASKPASS`-based SSH invocation pattern. At `16:57:18.588 UTC`, Rule `31301` recorded an Nginx error-log message: `Primary script unknown`, with the same client and misspelled request path. This is consistent with PHP-FPM being unable to resolve the requested script. The command string is preserved only in redacted form because it contained a plaintext lab credential.

This request therefore gave the investigation a concrete network indicator: `192.168.193.131` was the source address recorded for this HTTP request. In the lab topology this address is associated with the Kali test host. It identifies the recorded request source, not the real-world person behind the keyboard, and it does not by itself prove that this same host originated the earlier Windows SSH session.

At `16:58:03.043 UTC`, Windows ran the same discovery command that the request carried (PID `28632`), under `cmd.exe` (PID `13912`) started by `sshd-session.exe`, so it arrived over SSH. The operator likely resent it to the correctly spelled file (inferred; that request is not preserved). At `16:58:25 UTC`, `sshd-session.exe` started `cmd.exe` (PID `27636`) for the `ps_test.txt` command.

See [Limitations](../README.md#limitations).

For the likely origin of the SSH activity, see [SSH source assessment](../README.md#ssh-source-assessment).

## Attack-chain assessment

| Stage | Interpretation | Evidence status |
|---|---|---|
| Web-shell placement | Suspicious PHP artifact placed in web upload directory | File creation observed; execution not independently proven |
| Network reconnaissance | Probing from DMZ web server toward Windows | Denied multi-port connections observed |
| Failed logons / access | Repeated failed logons followed by SSH-associated service-logon activity | Sequence observed; exact source IP and web-shell linkage unconfirmed |
| Windows command execution | Encoded PowerShell process observed | Confirmed process telemetry |
| Backdoor / persistence | Two attempts to create `WinUpdateHelper` | Attempts observed; success unknown |
| Source indicator | Nginx records `192.168.193.131` for the mistyped HTTP request | IP identified; human identity and link to SSH session unconfirmed |

## Tier 2 priorities

1. Preserve and inspect the original PHP artifact and determine how it was introduced and whether it was executable from the upload directory.
2. Retrieve Windows Security and OpenSSH event fields containing source addresses to confirm the origin of the failed and successful SSH-associated logons.
3. Verify `WinUpdateHelper` using Task Scheduler operational telemetry and Security Event ID `4698`; determine whether it ran.
4. Correlate process creation, logon, Nginx, and pfSense timestamps using a consistent UTC timeline.
5. Treat `192.168.193.131` as the source IP of the final HTTP request and validate the lab host mapping; do not attribute a human identity from an IP address alone.

## Final assessment

The evidence supports a **HIGH / TRUE POSITIVE suspicious-activity escalation** in the authorized lab. The likely operator sequence was to place a web-shell artifact, perform network reconnaissance, attempt SSH access to `10.10.10.2`, execute Windows commands, and attempt persistence through `WinUpdateHelper`. The corresponding Nginx log exposed the request source IP `192.168.193.131`. The Nginx request contains an SSH command pattern aimed at `10.10.10.2`, which strengthens the evidence that an SSH attempt was constructed in the web request. See [Limitations](../README.md#limitations).
