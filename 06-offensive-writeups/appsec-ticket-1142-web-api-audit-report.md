# AppSec / SOC Audit Report — Ticket #1142 (Web & API Auth Compromise)

| Field | Details |
| :--- | :--- |
| **Ticket ID** | APPSEC-1142 (Simulated Production Web/API Security Audit Lab) |
| **Verdict** | **True Positive — Critical AppSec & Cloud Escalation** |
| **Severity** | **Critical** (JWT `alg:none` Admin Bypass + Cloud SSRF IAM Credential Theft + IDOR PII Leak + CORS + Insecure Cookies) |
| **Attacker Source** | `203.0.113[.]88` (Authenticated initially as low-privilege customer `user_104`) |

---

## 1. Executive Summary

API gateway audit logs revealed a severe multi-vulnerability chain exploited by `203.0.113[.]88` (`user_104`). Starting from a normal customer login that returned an unprotected session cookie, the attacker enumerated other customers' PII via **IDOR/BOLA**, bypassed admin authentication using a forged unsigned **`"alg": "none"` JWT** to export 12,400 customer records, verified a **reflective CORS + credentials** flaw on billing data, and exploited **SSRF** on `/api/v1/webhook/preview` against AWS **IMDSv1 (`169.254.169.254`)** to steal temporary IAM Role credentials for `prod-web-role`.

---

## 2. Findings Summary & Remediation Matrix

| # | Time (UTC) | Endpoint | Vulnerability (OWASP) | Evidence / Impact | Concrete Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `08:45:00` | `POST /api/v1/login` | **Insecure Cookie Flags** (A07 Auth Failures) | `Set-Cookie: session_id=...; Path=/` missing **`HttpOnly`, `Secure`, `SameSite`** | Add `HttpOnly; Secure; SameSite=Lax` to all session cookies |
| **2** | `08:46:10–13` | `GET /api/v1/invoices/{id}` | **IDOR / BOLA** (API1:2023) | `user_104` retrieved invoices `105` & `106` (`200 OK`), leaking other customers' PII | Enforce server-side ownership checks (`invoice.owner_id == auth_user.id`) & use UUIDs |
| **3** | `08:48:05` | `GET /api/v1/admin/export-users` | **JWT `alg:none` Bypass** (A07 Auth Failures) | Forged unsigned JWT (`{"alg":"none"}`, `{"role":"superadmin"}`, empty sig) exported 12,400 user records | Enforce strict JWT library algorithm allowlist (`HS256`/`RS256` only), explicitly reject `none`, verify signatures before decoding claims |
| **4** | `08:49:20` | `GET /api/v1/account/billing` | **CORS Misconfiguration** (A05 Security Misconfig) | Reflected untrusted `Origin: https://evil-attacker.site` with `Access-Control-Allow-Credentials: true` | Replace origin reflection with a strict static allowlist of trusted corporate origins |
| **5** | `08:51:44` | `POST /api/v1/webhook/preview` | **SSRF → AWS IMDSv1 Theft** (A10 SSRF) | Submitted `http://169.254.169.254/latest/meta-data/iam/security-credentials/prod-web-role`, leaking `ASIA...` AWS IAM credentials | Enforce **AWS IMDSv2** (`HttpTokens=required`), block RFC1918 & link-local (`169.254.0.0/16`) IPs on server-side fetchers, rotate `prod-web-role` sessions immediately |

---

## 3. Immediate Incident Response Actions

1. **AWS Cloud Containment:** Immediately revoke all active temporary sessions for IAM Role **`prod-web-role`** (attach an inline `DateLessThan` token revocation policy) and hunt **AWS CloudTrail** for any API calls made using `ASIAIOSFODNN7EXAMPLE` or from `203.0.113[.]88`.
2. **Application Emergency Patch:** Take `/api/v1/webhook/preview` and `/api/v1/admin/export-users` offline or restrict behind WAF/VPN until the JWT verification library and SSRF egress filters are patched.
3. **Account & Breach Scoping:** Block `203.0.113[.]88`, suspend `user_104`, invalidate all active JWTs/session cookies (rotate signing keys), and initiate breach notification assessment for the 12,400 exported customer records.
