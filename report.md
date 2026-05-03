# SecureShield – Mini Project II Report
**A Role-Based Access Control (RBAC) API**

---

## 1. Why Salting is Necessary to Prevent Rainbow Table Attacks

A **rainbow table** is a precomputed lookup table that maps common passwords to their hash values. Without salting, an attacker who obtains a database of hashed passwords can instantly reverse-lookup any hash that appears in the table — no brute-force required.

**Salting** defeats this attack by appending (or prepending) a unique random value — the *salt* — to each password *before* hashing it. This means:

- Two users with the **same password** will produce **different hash values** in the database, because each gets a unique salt.
- A precomputed rainbow table would need to be rebuilt from scratch for every possible salt value, making it computationally infeasible.
- Even a powerful GPU cluster cannot reuse a rainbow table once salts are involved; the attacker is forced into a per-user brute-force attack instead.

In this project, `Flask-Bcrypt` handles salting automatically. The bcrypt algorithm generates a cryptographically random 128-bit salt for every `generate_password_hash()` call and embeds it in the resulting hash string. During login, `check_password_hash()` extracts the stored salt, re-hashes the provided password with it, and compares — no plaintext is ever stored or transmitted.

---

## 2. Risks of Storing Sensitive Data Inside a JWT Payload

A JWT consists of three Base64url-encoded parts: **Header**, **Payload**, and **Signature**. The payload is **not encrypted** — it is only *signed*. Any party who intercepts the token can decode the header and payload with a single `base64` decode call, without knowing the secret key.

**Concrete risks if sensitive data is placed in the payload:**

| Risk | Explanation |
|---|---|
| **Confidentiality breach** | Data such as passwords, SSNs, or PII stored in the payload is trivially readable by anyone who holds the token (e.g., the user, a proxy, an attacker via XSS). |
| **Token interception** | If the token travels over HTTP (or is leaked via browser history / logs), all payload fields are exposed in cleartext. |
| **Irrevocability** | JWTs are stateless. Once issued, a token carrying sensitive data continues to expose that data until expiry, even if the user changes their password. |
| **Log exposure** | Many frameworks log the full `Authorization` header for debugging. Sensitive payload fields would then appear in plain text in log files. |

**Best practice (followed in this project):** Store only the minimum necessary, non-sensitive claims in the JWT payload — in our case, `username`, `role`, and `exp` (expiry). Passwords, personal data, or any secret material must **never** appear in a JWT payload.

---

## Implementation Summary

| Task | Endpoint / Component | Description |
|---|---|---|
| 1 | `POST /register` | Passwords hashed with bcrypt before storage in `users.json` |
| 2 | `POST /login` | Issues a signed HS256 JWT containing `username`, `role`, `exp` |
| 3 | `@token_required` | Decorator validates JWT on every protected route |
| 4a | `GET /profile` | Accessible by both `user` and `admin` roles |
| 4b | `DELETE /user/<id>` | Accessible only by `admin`; returns 403 otherwise |
| 5 | `POST /logout` | Adds token to an in-memory blacklist; revoked tokens are rejected |
| 6 | Middleware in decorator | All 401/403 events logged to `security.log` with timestamp and route |
