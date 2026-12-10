# Windows & Linux OS Internals Forensics Cheat Sheet

A practical Blue Team & Purple Team quick-reference for host triage, process tree analysis, Event IDs, Sysmon telemetry, and persistence hunting.

---

## 1. Windows Process Tree Red Flags

| Process | Expected Normal Behavior | Instant Red Flags |
| :--- | :--- | :--- |
| **`lsass.exe`** | 1 instance only; Path: `C:\Windows\System32\lsass.exe`; Parent: `wininit.exe`; User: `SYSTEM` | Any non-system process opening handle to `lsass.exe` (Sysmon 10), `comsvcs.dll MiniDump`, or multiple instances |
| **`svchost.exe`** | Multiple instances OK; Path: `C:\Windows\System32\svchost.exe`; Parent: `services.exe` | Running from `C:\Users\Public\` or `%TEMP%`, wrong parent (`cmd.exe`/`powershell.exe`), or typosquatting (`svch0st.exe`) |
| **Office Apps** (`WINWORD.EXE`, `EXCEL.EXE`) | Spawned by `explorer.exe` | Spawning `powershell.exe`, `cmd.exe`, `mshta.exe`, `wscript.exe`, or `certutil.exe` (macro phishing!) |
| **Web Servers** (`w3wp.exe`, `nginx`, `java`) | Serve HTTP/app traffic | Spawning `cmd.exe`, `powershell.exe`, `whoami.exe`, `/bin/sh` (web shell / RCE!) |

---

## 2. High-Signal Windows Security, System & Sysmon Event IDs

| Channel | Event ID | Meaning | Analyst Focus |
| :--- | :--- | :--- | :--- |
| **Security** | **`4624`** | Successful Logon | Logon Types: `2` Interactive, `3` Network (SMB), `7` Unlock, **`10` RDP** |
| **Security** | **`4625`** | Failed Logon | Brute-force / password-spraying bursts |
| **Security** | **`4672`** | Special Privileges Assigned | Admin / privileged logon |
| **Security** | **`4688`** | New Process Created | Execution tracking (enable command-line auditing) |
| **Security** | **`4698`** | Scheduled Task Created | Persistence (`schtasks`) |
| **Security** | **`4720` / `4732`** | User Created / Added to Local Group | Backdoor local admin creation |
| **System** | **`7045`** | New Service Installed | **PsExec (`PSEXESVC`)** lateral movement & service persistence |
| **PowerShell** | **`4104`** | Script Block Logging | Captures decoded/deobfuscated PowerShell script content |
| **Sysmon** | **`1`** | Process Creation | ParentImage + Image + full CommandLine + file hashes |
| **Sysmon** | **`3`** | Network Connection | Maps outbound IP/port directly to the exact `.exe` |
| **Sysmon** | **`10`** | ProcessAccess | Detects `lsass.exe` memory dumping (`rundll32`/`comsvcs.dll`/Mimikatz) |
| **Sysmon** | **`11`** | FileCreate | Payload drops in `C:\Users\Public\`, `%TEMP%`, Startup folders |
| **Sysmon** | **`13`** | RegistryEvent (Value Set) | Registry `Run` key persistence (`HKCU`/`HKLM\...\Run`) |
| **Sysmon** | **`22`** | DNS Query | Maps suspicious DNS lookups directly to the originating process |

---

## 3. Persistence Hunting Checklist (Windows vs. Linux)

| Platform | Top Persistence Locations to Inspect |
| :--- | :--- |
| **Windows** | `HKCU`/`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, Scheduled Tasks (`4698`), Windows Services (`7045`), Startup Folder, Rogue Local Admins (`4720`/`4732`), WMI Event Subscriptions |
| **Linux** | `/etc/passwd` (check for rogue **`UID=0`** accounts!), `~/.ssh/authorized_keys`, Cron jobs (`/etc/crontab`, `/etc/cron.d/`, `crontab -l`), Systemd services (`/etc/systemd/system/`), `~/.bashrc` & `/etc/profile` |

---

## 4. Essential Host Triage One-Liners

```powershell
# Windows: Decode UTF-16LE Base64 PowerShell (-enc) payload
[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('BASE64_HERE'))

# Windows: Inspect process parent-child hierarchy & paths
Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath | Format-Table -AutoSize

# Windows: Check current-user Registry Run persistence
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
```

```bash
# Linux: Audit SUID binaries (Privilege Escalation hunting)
find / -perm -4000 2>/dev/null

# Linux: Check for rogue UID 0 (root-equivalent) users
awk -F: '$3 == 0 {print $1}' /etc/passwd

# Linux: Inspect SSH logins & sudo abuse
grep -E "Accepted|Failed|sudo:" /var/log/auth.log
```
