# Sysmon event excerpts

Fields transcribed from Wazuh alerts of 21 December 2026 (UTC). These are excerpts, not raw exports. The computer name is replaced with `LAB`.

| Process time | Rule | PID / parent | User | Activity |
|---|---|---|---|---|
| 16:55:26.887 | 100501 | 29164 / 16888 | LAB\labtarget | Encoded PowerShell registering `WinUpdateHelper` |
| 16:56:25.401 | 92032 | 28580 / 26260 | LAB\labtarget | `backdoor-check` write, chained with `schtasks /Create` |
| 16:58:02.848 | 92052 | 13912 / 15516 (`sshd-session.exe`) | LAB\labtarget | `cmd.exe` launching the discovery command (Logon ID `0x2981b48`) |
| 16:58:03.043 | 92032 | 28632 / 13912 | LAB\labtarget | `whoami; hostname; $env:USERPROFILE; Get-Process -Name powershell,cmd` |
| 16:58:25.217 | 92052 | 27636 / 9512 (`sshd-session.exe`) | LAB\labtarget | `cmd.exe` launching the `ps_test.txt` command |
| 16:58:25.402 | 92032 | 24784 / 27636 | LAB\labtarget | `ps_test.txt` write and read |

| File time | Rule | PID | File |
|---|---|---|---|
| 16:55:28.031 | 92213 | 29164 | `__PSScriptPolicyTest_srhtomnr.okx.ps1` |
| 16:56:30.579 | 92213 | 28580 | `__PSScriptPolicyTest_oyer0ug3.tv4.ps1` |
| 16:58:07.767 | 92213 | 28632 | `__PSScriptPolicyTest_c4yh0gnj.4xi.ps1` |
| 16:58:30.054 | 92213 | 24784 | `__PSScriptPolicyTest_f0gjiecn.pse.ps1` |
