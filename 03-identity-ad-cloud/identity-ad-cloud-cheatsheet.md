# Active Directory & Cloud IAM Threat-Hunting Cheat Sheet

A practical Purple Team reference for Active Directory attacks/detections, BloodHound attack paths, AWS IAM/CloudTrail auditing, and Microsoft Entra ID threat hunting.

---

## 1. Active Directory Core Attacks & Event IDs

| Attack | Mechanism | Windows Event ID | Key Detection Signal |
| :--- | :--- | :--- | :--- |
| **Kerberoasting** (`T1558.003`) | Normal user requests TGS tickets for SPN service accounts & cracks hashes offline | **`4769`** | RC4 encryption (**`0x17`**) + rapid burst of distinct SPN requests from one user |
| **AS-REP Roasting** (`T1558.004`) | Targets accounts with Kerberos pre-auth disabled to crack `AS-REP` offline | **`4768`** | Pre-Authentication Type **`0`** |
| **Pass-the-Hash** (`T1550.002`) | Authenticates laterally over SMB/WinRM using stolen NTLM hash (no plaintext needed) | **`4624`** | Logon Type **`3`** (Network) with **`NTLM`** auth package from an unusual workstation |
| **DCSync** (`T1003.006`) | Non-DC machine impersonates a Domain Controller to replicate `NTDS.dit` hashes | **`4662`** | `DS-Replication-Get-Changes-All` (`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`) from a **non-DC** account/IP |
| **Golden Ticket** (`T1558.001`) | Forges Domain Admin TGTs using stolen **`krbtgt`** account hash | **`4769`** | Abnormal ticket lifetimes/nonexistent users. **Remediation: reset `krbtgt` TWICE!** |

---

## 2. AWS IAM & CloudTrail High-Signal Audit Checklist

- **Policy Evaluation Rule:** An **Explicit `Deny`** ALWAYS overrides any `Allow`.
- **High-Risk IAM Privilege Escalation Actions:**
  - `iam:AttachUserPolicy` / `iam:PutUserPolicy` (attach `AdministratorAccess` to self)
  - `iam:CreateAccessKey` (generate persistent backdoor keys on admin accounts)
  - `iam:PassRole` + `ec2:RunInstances` / `lambda:CreateFunction` (assume higher-priv role via compute)
  - Wildcard `"Action": "*", "Resource": "*"`
- **CloudTrail Events to Alert On Immediately:** `AttachUserPolicy`, `PutUserPolicy`, `CreateAccessKey`, `CreateLoginProfile`, `StopLogging` / `DeleteTrail`, `GetSecretValue`, unexpected bulk `s3:GetObject`.

---

## 3. Microsoft Entra ID (Azure AD) Modern Threat Signals

| Threat | What Happens | SOC Detection Clues |
| :--- | :--- | :--- |
| **MFA Fatigue** | Attacker spams MFA push prompts until user approves | Repeated failed/denied MFA prompts followed by sudden approval at odd hours → *Mitigate with Number Matching / FIDO2* |
| **AiTM Session Token Theft** | Reverse-proxy phishing steals authenticated session cookie *after* MFA | **Impossible Travel** (geo jump in minutes), same `SessionId` reused with `Satisfied by existing session token`, abrupt **User-Agent** shift (`Chrome` → `python-requests`) |
| **Illicit OAuth Consent** | Victim approves malicious 3rd-party app with Graph API scopes | Audit event `Add delegated permission grant` with high-risk scopes (`Mail.Read`, `Files.Read.All`, `Mail.ReadWrite`) |
