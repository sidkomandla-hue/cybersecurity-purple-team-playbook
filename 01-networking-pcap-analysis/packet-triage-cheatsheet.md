# Packet Triage & Wireshark Cheat Sheet

A practical SOC & Purple Team quick-reference for rapid PCAP triage, network forensics, and protocol analysis.

---

## 1. First 3 Clicks on Any New PCAP
1. **`Statistics → Protocol Hierarchy`** — Spot unexpected protocols or traffic spikes (DNS floods, SMB, cleartext HTTP/FTP).
2. **`Statistics → Conversations`** — Identify top talkers (which internal IP is generating abnormal connections or data volume).
3. **`File → Export Objects → HTTP` / `SMB`** — Carve downloaded scripts, binaries, or staged files directly out of unencrypted streams.

---

## 2. High-Signal Wireshark Display Filters

| Investigation Goal | Wireshark Display Filter |
| :--- | :--- |
| Isolate one IP (src or dst) | `ip.addr == 192.168.10.55` |
| Filter source IP only | `ip.src == 192.168.10.55` |
| Exclude noisy host | `!(ip.addr == 192.168.10.2)` |
| Detect TCP SYN port scans | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| Find open ports replied during scan | `tcp.flags.syn == 1 && tcp.flags.ack == 1` |
| Find closed/reset ports | `tcp.flags.reset == 1` |
| List all HTTP requests | `http.request` |
| Find HTTP POST (logins / uploads) | `http.request.method == "POST"` |
| Search HTTP payloads for keywords | `http contains "password"` |
| List all DNS queries (exclude replies) | `dns.flags.response == 0` |
| Spot failed DNS lookups (DGA / recon) | `dns.flags.rcode == 3` |
| Inspect TLS target domains (SNI) | `tls.handshake.extensions_server_name` |
| Filter Windows SMB lateral movement | `smb2` |

*Tip: Right-click any suspicious packet → **Follow → TCP Stream** (or **HTTP Stream**) to read the full conversation.*

---

## 3. Top 15 Security-Relevant Ports

| Port | Protocol | Service | Primary Threat / Investigation Focus |
| :--- | :--- | :--- | :--- |
| `21` | TCP | FTP | Cleartext credentials, anonymous access |
| `22` | TCP | SSH | Brute force, stolen private keys, tunneling |
| `25` | TCP | SMTP | Phishing delivery, open relays, spoofing |
| `53` | UDP/TCP | DNS | DNS tunneling/exfiltration, DGA C2, zone transfer |
| `80` | TCP | HTTP | Cleartext auth, payload staging, web exploits |
| `88` | TCP/UDP | Kerberos | Active Directory auth, Kerberoasting, AS-REP Roasting |
| `135` | TCP | MS-RPC | WMI / DCOM lateral movement |
| `389 / 636` | TCP | LDAP / LDAPS | Active Directory enumeration (BloodHound) |
| `443` | TCP/UDP | HTTPS / QUIC | Encrypted C2 beaconing (check SNI, cert, timing, JA4) |
| `445` | TCP | SMB | File share access, Pass-the-Hash, PsExec, ransomware spread |
| `1433 / 3306 / 5432` | TCP | MSSQL / MySQL / PG | Exposed databases & unauthorized queries |
| `3389` | TCP | RDP | Brute force, credential stuffing, interactive lateral movement |
| `5985 / 5986` | TCP | WinRM | Remote PowerShell execution / lateral movement |

---

## 4. Network Triage Red Flags

- **Half-Open SYN Scan (`nmap -sS`):** Rapid `SYN` probes across many destination ports from one source IP; open ports return `SYN-ACK` (followed by `RST`), closed ports return `RST-ACK`.
- **Cleartext Auth & CLI User-Agents:** Credentials sent over HTTP (`80`) or unusual `User-Agent` strings (`curl/`, `PowerShell/`, `python-requests/`) hitting admin panels or external staging servers (`SimpleHTTP`).
- **DNS Tunneling / Exfiltration:** Long or high-entropy hex/base64 subdomains (`<encoded>.domain.tld`) queried repeatedly toward a single rare/newly registered domain.
- **Encrypted HTTPS C2 Beaconing:** Even when payload is encrypted, inspect **TLS SNI**, **certificate age/issuer**, **regular beacon intervals** (e.g., every 30s/60s), and **JA3/JA4 fingerprints**.

---

## 5. Quick CLI Network & Decode Helpers

```powershell
# Decode Hex-encoded DNS tunneling chunks in Python
python -c "print(bytes.fromhex('464c4147').decode())"

# Inspect open ports & owning PIDs (Windows)
netstat -ano

# Check HTTP headers directly (Windows)
curl.exe -I https://example.com

# Quick tshark triage one-liner
tshark -r capture.pcap -Y "http.request || dns.flags.response == 0 || tls.handshake.extensions_server_name"
```
