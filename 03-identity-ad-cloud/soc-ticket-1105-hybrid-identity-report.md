# SOC Incident Triage Report — Ticket #1105 (Hybrid Identity Breach)

| Field | Details |
| :--- | :--- |
| **Ticket ID** | SOC-1105 (Simulated On-Prem AD + AWS CloudTrail + Entra ID Lab) |
| **Verdict** | **True Positive — Critical Escalation to Incident Response** |
| **Severity** | **Critical** (Kerberoasting → DCSync Domain Takeover + AWS Admin Escalation/S3 PII Exfil + Entra ID AiTM Token Theft & OAuth Persistence) |
| **Telemetry Sources** | Windows Domain Controller Security Logs (`DC-01`), AWS CloudTrail, Microsoft Entra ID Sign-In & Audit Logs |

---

## 1. Executive Summary

Hybrid identity triage uncovered three coordinated identity compromises across on-premises Active Directory, AWS, and Microsoft Entra ID:
1. **Active Directory (`corp.local`):** User `r.patel` (`10.20.1.33`) executed a Kerberoasting burst (`4769`, RC4 `0x17`), cracked service account `svc_mssql`, pivoted via NTLM (`4624` Logon Type `3`), and performed a **DCSync** attack (`4662`) against `DC-01.corp.local`, compromising `NTDS.dit`.
2. **AWS Cloud:** Compromised IAM user `ci_builder` from `198.51.100[.]77` escalated itself to `AdministratorAccess` via `iam:AttachUserPolicy`, planted backdoor persistence via `iam:CreateAccessKey` on `admin_ops`, and exfiltrated `corp-prod-backups/customer_pii_2026.sql.gz`.
3. **Microsoft Entra ID:** `sarah.chen@corp.com`'s active session (`sess-9981-alpha`) was replayed 6 minutes after a legitimate Bengaluru login from `Frankfurt, DE` (`185.199.110[.]55`) using `python-requests/2.32.3` (**AiTM Token Theft / Impossible Travel**), followed by an illicit OAuth consent grant to `PDFInvoiceViewer-Pro` (`Mail.Read`, `Files.Read.All`).

---

## 2. Reconstructed Timeline & MITRE ATT&CK Mapping

### Part A — On-Premises Active Directory

| Time (UTC) | Event ID | Observed Activity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `09:45:01–03` | `4769` | `r.patel@corp.local` (`10.20.1.33`) requested 3 service tickets (`svc_mssql`, `svc_web`, `svc_fin_sql`) in 3 seconds using RC4 (`0x17`) | `T1558.003` Kerberoasting |
| `09:50:00` | `4662` | *(Benign Baseline)* `DC-02$` (`10.20.0.11`) performed normal inter-DC replication — ruled out | — |
| `10:05:14` | `4624` | `svc_mssql` authenticated to `APP-SRV-01` from `10.20.1.33` via **LogonType `3` (Network) / NTLM** | `T1550.002` Pass-the-Hash / Lateral Movement |
| `10:08:42` | `4662` | Non-DC account **`svc_mssql`** (`10.20.1.33`) executed `DS-Replication-Get-Changes-All` against `DC-01` | `T1003.006` DCSync |

### Part B — AWS CloudTrail & Microsoft Entra ID

| Time (UTC) | Source | Observed Activity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `10:01:12` | CloudTrail | `ci_builder` (`198.51.100[.]77`) called `AttachUserPolicy` (`AdministratorAccess`) on itself | `T1098` Account Manipulation / PrivEsc |
| `10:01:45` | CloudTrail | `ci_builder` called `CreateAccessKey` on `admin_ops` for backdoor persistence | `T1098.001` Additional Cloud Credentials |
| `10:02:30` | CloudTrail | `ci_builder` downloaded `arn:aws:s3:::corp-prod-backups/customer_pii_2026.sql.gz` | `T1530` Data from Cloud Storage |
| `10:06:10` | Entra ID | `sarah.chen@corp.com` session `sess-9981-alpha` replayed from `Frankfurt, DE` (`185.199.110[.]55`, `python-requests`) 6 min after Bengaluru login | `T1539` Steal Web Session Cookie (AiTM) |
| `10:08:02` | Entra ID | `Add delegated permission grant` for rogue app `PDFInvoiceViewer-Pro` (`Mail.Read`, `Files.Read.All`) | `T1528` Steal Application Access Token (Illicit Consent) |

---

## 3. Indicators of Compromise (Defanged)

| Type | Indicator | Context |
| :--- | :--- | :--- |
| **Internal Host** | `10.20.1.33` (`WKSTN-33`) | Origin of Kerberoasting, NTLM pivot, and DCSync |
| **Compromised AD Accounts** | `r.patel`, `svc_mssql` (+ full domain `NTDS.dit` assumed exposed) | AD escalation chain |
| **External AWS Attacker IP** | `198.51.100[.]77` | AWS CLI IAM PrivEsc & S3 PII download |
| **External Entra Attacker IP** | `185.199.110[.]55` | Frankfurt AiTM session replay & OAuth consent abuse |
| **Malicious OAuth App** | `PDFInvoiceViewer-Pro` | Granted `Mail.Read` and `Files.Read.All` |
| **Exfiltrated Cloud Asset** | `s3://corp-prod-backups/customer_pii_2026.sql.gz` | Customer PII backup downloaded |

---

## 4. Containment & Remediation Plan

1. **Active Directory (Domain-Wide Recovery):**
   - Isolate `WKSTN-33` (`10.20.1.33`) and disable `r.patel` and `svc_mssql`; remove excessive AD replication rights from `svc_mssql`.
   - **Reset the `krbtgt` password TWICE** (waiting for full DC replication between resets) to invalidate any forged **Golden Tickets**, and initiate a domain-wide password reset for privileged accounts.
   - Enforce AES-only Kerberos encryption and long random gMSA passwords for service accounts.
2. **AWS Cloud:**
   - Immediately revoke active access keys for `ci_builder` and delete the unauthorized access key created on `admin_ops`.
   - Detach `AdministratorAccess` from `ci_builder`, audit CloudTrail for any new IAM roles/users/Lambda persistence, and enforce **Principle of Least Privilege** (replace static IAM user keys with short-lived STS Roles).
3. **Microsoft Entra ID:**
   - Immediately **revoke all active refresh/session tokens** for `sarah.chen@corp.com` and reset her password.
   - Delete the enterprise app / revoke OAuth consent for `PDFInvoiceViewer-Pro`, restrict non-admin OAuth consent tenant-wide, and enforce phishing-resistant **FIDO2/Passkey MFA** + Conditional Access token protection.
