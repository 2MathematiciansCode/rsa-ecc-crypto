# Security Policy

## Supported versions

| Version | Supported |
|:--|:--|
| 1.x | ✓ |

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Report privately using GitHub's
[private vulnerability reporting](https://github.com/2MathematiciansCode/rsa-ecc-crypto/security/advisories/new)
(**Security → Report a vulnerability**) or email the maintainer listed on the GitHub profile.

Include the affected component (Python library, CLI, or web demo), steps to reproduce, and impact.
We aim to acknowledge reports within 72 hours and will credit reporters unless asked otherwise.

## Security model

- **Static site, local-only secrets.** The live demo is a static site whose cryptography runs
  entirely in the browser through the Web Crypto API. Keys, plaintexts, ciphertexts, and
  signatures are generated in and never leave the page's memory. There is no backend that sees them.
- **Educational Python implementation.** The `crypto_system` package is a pure-Python
  implementation written for auditability and interoperability. It is cross-tested against
  OpenSSL's `cryptography` library and the RFC 6979 known-answer vectors, but it is **not** a
  replacement for a hardened library in production (see *Known limitations*).

## Hardening in this repository

**Web layer (Cloud Run via nginx; meta CSP for GitHub Pages)**

- Strict `Content-Security-Policy`: `default-src 'self'`, `script-src 'self'`, `style-src 'self'`,
  `connect-src 'none'`, `media-src 'none'`, `object-src 'none'`, `base-uri 'none'`,
  `form-action 'none'`, `frame-ancestors 'none'`, `upgrade-insecure-requests`
- `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`,
  `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, `server_tokens off`
- GET/HEAD-only methods (other methods return 405), small request-body limit, no directory listing
- No third-party scripts, fonts, analytics, or CDNs; all assets are served from the same origin
- No `innerHTML`, `eval`, `new Function`, inline scripts, or inline event handlers in the frontend
- Outbound browser requests are blocked by `connect-src 'none'`, so even script injection could not
  exfiltrate keys over fetch/XHR/WebSocket/beacon

**Input validation**

- RSA-OAEP plaintext length is enforced per key size (e.g. 190 bytes for RSA-2048 with SHA-256)
- Base64 inputs are strictly decoded with a 1 MB size cap; ciphertext and signature byte lengths
  are validated before any crypto operation
- Invalid signatures, tampered ciphertexts, malformed PEM, invalid curve points, and out-of-range
  scalars are all rejected with explicit tests

**Cryptographic implementation**

- RSA private-key operations use CRT with **random blinding**, so the exponentiation never runs
  directly on attacker-supplied values
- RSA uses OAEP randomization for encryption and PSS with a 32-byte salt for signatures
- ECDSA uses RFC 6979 deterministic nonces (no RNG failure risk at signing time)
- Secret comparisons (OAEP hash check, PSS hash check) use `hmac.compare_digest`
- Each supported curve is validated before use (`Curve.is_valid`); public keys are checked to be on
  the curve and not the point at infinity

**Repository and supply chain**

- GitHub Actions CI: `black --check`, `ruff` (including bandit-style `S` rules), tests on Python
  3.10/3.11/3.12, JavaScript syntax check, and `pip-audit` dependency audit
- CodeQL static analysis for Python and JavaScript/TypeScript on push, PRs, and weekly schedule
- Dependabot updates for pip packages, GitHub Actions, and the Docker base image
- GitHub vulnerability alerts, automated security fixes, and secret scanning / push protection
- Actions workflows declare least-privilege `permissions` (`contents: read` for CI)
- No secrets in the repository; CLI-generated keys go to git-ignored `keys/`

## AI-based attacks

The project has **no AI/LLM features, prompts, chatbots, or user-generated content**, so classic
AI attack surfaces (prompt injection, model/tool exfiltration, RAG poisoning) do not exist here.
Concrete properties relevant to AI-driven threats:

- **No exfiltration path:** the browser cannot make network requests (`connect-src 'none'`) and
  never persists keys (no localStorage, cookies, or analytics), so an AI-assisted or automated
  attacker in the page has nothing to steal and no channel to send it through.
- **No untrusted code supply chain:** zero runtime dependencies in Python and zero third-party
  scripts in the browser; the only remote code is the repository itself, reviewed in public.
- **Automated vulnerability discovery is welcome:** CodeQL, bandit rules, pip-audit, and the
  cross-library test suite run on every push; the math is standard (RFC 8017, FIPS 186-5, RFC
  6979) and public test vectors are reproduced exactly.
- **LLMs do not break RSA-2048 or P-256/P-384:** no known AI technique changes the
  computational hardness of factoring or the elliptic-curve discrete log problem. The realistic
  threats are implementation errors, side channels, key mismanagement, and — long-term — quantum
  computing (Shor's algorithm), which is a separate migration to ML-KEM/ML-DSA.

## Known limitations (not vulnerabilities)

- The pure-Python implementations prioritize clarity: affine-coordinate scalar multiplication and
  straightforward OAEP/PSS are **not side-channel hardened**, and the library has not undergone an
  independent security audit. Use OpenSSL, `cryptography`, or libsodium for production systems.
- GitHub Pages cannot attach custom HTTP headers; there the CSP `<meta>` tag enforces the
  script/style/connect restrictions. Cloud Run serves the full header set.
- RSA and ECC are quantum-vulnerable. Plan post-quantum migration for long-lived systems.
