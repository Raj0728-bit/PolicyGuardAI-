# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **PolicyGuard AI**, please report it responsibly rather than opening a public issue:

- **Contact:** Raj Rawat (`officialraj0728@gmail.com`)
- **Include:** Steps to reproduce, affected endpoint or component, and potential impact.

## Built-In Defense Controls

1. **AES-256-GCM Encryption at Rest:** Bound to each tenant's `user_id` via GCM Associated Authenticated Data (AAD).
2. **Pre-LLM PII & Secret Redaction:** Masks emails, phone numbers, SSNs/national IDs, IBANs, IPv4 addresses, API secrets, and Luhn-validated credit card numbers before external LLM calls.
3. **Strict Tenant Isolation:** Enforced across SQLAlchemy queries (`user_id == jwt.sub`) and ChromaDB metadata filters.
4. **Session Hardening:** Bcrypt (12 rounds), HS256 JWT access + rotating refresh tokens, JTI revocation, `token_version` invalidation, and brute-force account lockout.
5. **Transport & Upload Guards:** 15 MB file cap, 2 MB JSON payload cap, magic-byte file verification, `slowapi` rate limiting, and strict security headers.
