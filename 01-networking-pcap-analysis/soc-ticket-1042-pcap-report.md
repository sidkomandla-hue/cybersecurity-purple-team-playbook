# SOC Incident Triage Report — Ticket #1042 (PCAP Analysis)

| Field | Details |
| :--- | :--- |
| **Ticket ID** | SOC-1042 (Simulated Enterprise Breach Lab) |
| **Analyst** | Tier-1 SOC Triage |
| **Verdict** | **True Positive — Escalate to Tier-2 / Incident Response** |
| **Severity** | **High** (Internal Recon + Credential Access + Payload Staging + Confirmed DNS Data Exfiltration + Active C2) |
| **Affected Assets** | `192.168.10.55` (Compromised Internal Host), `192.168.10.10` (Targeted Internal Web/Admin Server) |
| **Tools Used** | Wireshark, `tshark`, Python 3 (`bytes.fromhex`) |

---

## 1. Executive Summary

Network packet analysis of the `192.168.10.0/24` subnet confirmed a multi-stage intrusion originating from internal host **`192.168.10.55`**. The host performed an internal TCP SYN port scan against server **`192.168.10.10`**, authenticated to an unencrypted admin portal using cleartext `svc_backup` credentials via `curl`, downloaded a PowerShell staging script from external server `185.220.101[.]42:8080`, exfiltrated a hex-encoded sensitive string via DNS tunneling to `cdn-telemetry-sync[.]xyz`, and established periodic 30-second encrypted HTTPS C2 beacons to `sync-api.cdn-telemetry-sync[.]xyz`.

Immediate host isolation, credential rotation for `svc_backup`, and perimeter IP/DNS blocking are recommended.

---

## 2. Reconstructed Attack Timeline & MITRE ATT&CK Mapping

| Stage | Rel. Time | Source → Destination | Protocol / Port | Observed Activity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Recon** | `~2.0s` | `192.168.10.55` → `192.168.10.10` | TCP (17 ports) | Half-open TCP `SYN` scan (`SYN` → `SYN-ACK` → `RST`). Identified open ports **`22` (SSH), `80` (HTTP), `445` (SMB)**. | `T1046` Network Service Discovery |
| **2. Auth / Access** | `~3.67s` | `192.168.10.55` → `192.168.10.10` | HTTP (`80`) | Cleartext `POST /admin/login` using `User-Agent: curl/8.9.1` with `svc_backup` / `Winter2026!Backup`. Returned `200 OK` + JWT token (`role: backup_admin`). | `T1078` Valid Accounts |
| **3. Staging** | `~5.30s` | `192.168.10.55` → `185.220.101[.]42` | HTTP (`8080`) | Downloaded `/updates/stage2.ps1` using `User-Agent: PowerShell/7.4` from a Python `SimpleHTTP/0.6` server. Script targeted local admins, Q4 finance archive, and DNS exfiltration. | `T1105` Ingress Tool Transfer |
| **4. Exfiltration** | `6.19s–8.68s` | `192.168.10.55` → `192.168.10.2` (DNS) | DNS (`53/UDP`) | Sent 4 hex-encoded `A` queries to `*.cdn-telemetry-sync[.]xyz`. Reassembled & decoded payload: **`FLAG{Q4_FINANCE_DB_EXFILTRATED}`**. | `T1048.003` Exfiltration Over Alternative Protocol (DNS) |
| **5. C2 Beaconing** | `38.75s, 68.84s, 98.93s` | `192.168.10.55` → `185.220.101[.]42` | TLS (`443`) | Automated HTTPS callbacks every **~30 seconds** with TLS SNI `sync-api.cdn-telemetry-sync[.]xyz`. | `T1071.001` Application Layer Protocol: Web Protocols |

---

## 3. Technical Evidence & Wireshark Filters Used

- **Port Scan Identification:**
  ```text
  tcp.flags.syn == 1 && tcp.flags.ack == 0
  ```
  Confirmed rapid `SYN` probes from `192.168.10.55` across 17 ports on `192.168.10.10`; verified open ports (`22, 80, 445`) via `tcp.flags.syn == 1 && tcp.flags.ack == 1`.

- **HTTP Credential Exposure & Payload Extraction:**
  ```text
  http.request
  ```
  Followed HTTP streams to inspect both the cleartext `POST /admin/login` payload and the `GET /updates/stage2.ps1` staging script.

- **DNS Exfiltration Analysis & Decoding:**
  ```text
  dns.flags.response == 0
  ```
  Extracted 4 hex-encoded subdomain labels sent to `cdn-telemetry-sync[.]xyz`:
  1. `464c41477b51345f` → `FLAG{Q4_`
  2. `46494e414e43455f` → `FINANCE_`
  3. `44425f455846494c` → `DB_EXFIL`
  4. `5452415445447d` → `TRATED}`

  ```python
  bytes.fromhex("464c41477b51345f46494e414e43455f44425f455846494c5452415445447d").decode()
  # Output: FLAG{Q4_FINANCE_DB_EXFILTRATED}
  ```

- **Encrypted C2 Inspection (TLS Metadata):**
  ```text
  tls.handshake.extensions_server_name
  ```
  Although payload traffic on port `443` was encrypted, TLS `ClientHello` SNI (`sync-api.cdn-telemetry-sync[.]xyz`) and consistent 30-second timestamp intervals confirmed automated C2 beaconing.

---

## 4. Indicators of Compromise (Defanged)

| Type | Indicator | Context |
| :--- | :--- | :--- |
| **External IP** | `185.220.101[.]42` | Payload staging (`:8080`) & HTTPS C2 (`:443`) |
| **Domain** | `cdn-telemetry-sync[.]xyz` | DNS tunneling exfiltration domain |
| **Subdomain (SNI)** | `sync-api.cdn-telemetry-sync[.]xyz` | TLS C2 beacon SNI |
| **URL Path** | `hxxp://185.220.101[.]42:8080/updates/stage2.ps1` | PowerShell staging script |
| **Compromised Account** | `svc_backup` | Authenticated to `192.168.10.10/admin/login` over cleartext HTTP |
| **Suspicious User-Agents** | `curl/8.9.1`, `PowerShell/7.4 (Windows NT 10.0)` | Automated login & script download |

---

## 5. Benign Traffic Excluded During Triage

Normal workstation traffic observed on the subnet and ruled out as noise:
- `192.168.10.12` → `github.com` (DNS + TLS), `portal.corp.local` (normal Chrome `GET /index.html`)
- `192.168.10.15` → `docs.microsoft.com`, `updates.ubuntu.com`

---

## 6. Containment, Eradication & Long-Term Hardening

### Immediate Containment
1. **Host:** Network-isolate `192.168.10.55` via EDR/switch (preserve volatile memory for forensics — do not power off immediately). Audit `192.168.10.10` for unauthorized files, persistence, or SMB/SSH lateral movement.
2. **Identity:** Immediately disable/rotate credentials for `svc_backup`, revoke active JWT/web sessions on `192.168.10.10`, and audit all systems where `svc_backup` has privileges.
3. **Network:** Block `185.220.101[.]42` at the perimeter firewall/proxy, sinkhole `*.cdn-telemetry-sync[.]xyz` at internal DNS, and hunt historical SIEM/DNS logs for any other internal hosts communicating with these IOCs.

### Long-Term Hardening & Detection Gaps to Close
- **Enforce HTTPS (TLS 1.3)** on all internal admin portals (`192.168.10.10/admin/login`) so credentials and JWTs never traverse the network in cleartext.
- **Deploy DNS Tunneling Detection:** Alert on high-entropy/long subdomain queries and newly registered `.xyz` domains.
- **Restrict Egress:** Block direct outbound HTTP/8080 from user workstations and enforce authenticated web proxy filtering + PowerShell Script Block Logging (Event ID 4104).
