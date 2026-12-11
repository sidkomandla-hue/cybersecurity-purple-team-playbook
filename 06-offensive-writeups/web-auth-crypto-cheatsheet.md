# Web Architecture, Authentication & Applied Cryptography Cheat Sheet

A practical Purple Team & AppSec reference covering cryptography fundamentals, cookie flags, JWT vulnerabilities, OAuth 2.0 vs. OIDC, CORS/SOP/CSP, and common web/API attack patterns.

---

## 1. Encoding vs. Hashing vs. Encryption

| Mechanism | Security Goal | Reversible? | Key? | Best-Practice Examples |
| :--- | :--- | :--- | :--- | :--- |
| **Encoding** | Transport/formatting (**NOT security**) | Yes | No | `Base64`, `Hex`, URL Encoding |
| **Hashing** | **Integrity** & password storage | **No** (one-way) | Salt (for passwords) | `SHA-256` (files), **`Argon2id` / `bcrypt`** (passwords — NEVER raw MD5/SHA-1) |
| **Symmetric Encryption** | Fast **Confidentiality** (bulk traffic/data) | Yes | 1 shared key | `AES-256-GCM`, `ChaCha20` |
| **Asymmetric Encryption** | Key exchange & **Digital Signatures** | Yes | Public + Private key pair | `RSA`, `ECC/ECDSA` (PKI / TLS handshake) |

---

## 2. Web Auth Security Controls & Attacks

### Secure Cookie Flags
```http
Set-Cookie: session_id=<random>; HttpOnly; Secure; SameSite=Lax; Path=/
```
- **`HttpOnly`** → Blocks JS (`document.cookie`) → prevents **XSS** session theft.
- **`Secure`** → Sends cookie ONLY over **HTTPS** → prevents cleartext MitM sniffing.
- **`SameSite=Strict` / `Lax`** → Blocks cross-site cookie attachment → prevents **CSRF**.

### JWT (`Header.Payload.Signature`)
- **Signed, NOT encrypted** — anyone can Base64Url-decode Header and Payload! Never store secrets/passwords inside claims.
- **Top JWT Attacks:** `"alg": "none"` unsigned bypass, weak `HS256` HMAC secret cracking, missing signature/expiration validation, algorithm confusion (`RS256` → `HS256`).
- **Fix:** Hardcode an explicit algorithm allowlist on the server (reject `none`), use strong signing keys (or asymmetric `RS256`/`ES256`), and strictly verify `signature`, `exp`, `iss`, and `aud`.

### OAuth 2.0 vs. OIDC
- **OAuth 2.0 = Authorization** (issues **Access Token** to access resources/APIs).
- **OIDC = Authentication** built on OAuth 2.0 (issues signed **ID Token** JWT proving user identity).

---

## 3. Browser Boundaries & High-Impact Web/API Vulnerabilities

- **Origin:** `Scheme + Host + Port` (enforced by Same-Origin Policy).
- **Dangerous CORS:** Reflecting an arbitrary `Origin` in `Access-Control-Allow-Origin` **with** `Access-Control-Allow-Credentials: true` allows malicious sites to steal authenticated user responses.
- **IDOR / BOLA:** Missing server-side object-ownership checks (`/api/invoices/105` accessed by `user_104`).
- **SSRF (Server-Side Request Forgery):** Abusing server-side URL fetchers to hit internal services like **AWS IMDSv1** (`http://169.254.169.254/latest/meta-data/`) → *Mitigate with **IMDSv2** + strict outbound URL allowlists/IP blocking.*
