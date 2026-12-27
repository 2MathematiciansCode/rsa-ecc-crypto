# RSA × ECC Crypto System

[![Live Demo](https://img.shields.io/badge/live%20demo-Cloud%20Run-22d3ee)](https://rsa-ecc-crypto-733599520912.europe-west1.run.app)
[![CI](https://github.com/2MathematiciansCode/rsa-ecc-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/2MathematiciansCode/rsa-ecc-crypto/actions)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A complete public-key cryptography system built around **RSA** and **elliptic-curve cryptography**:

- **Pure-Python, zero-dependency** implementations of RSA-OAEP, RSA-PSS, ECDSA (with RFC 6979 deterministic nonces) and ECDH
- **Standard PEM/DER key serialization** that interoperates with OpenSSL, `cryptography`, and TLS tooling
- **`crypto-system` CLI** for key generation, encryption, signatures, and key agreement
- **Live browser playground** — [rsa-ecc-crypto-733599520912.europe-west1.run.app](https://rsa-ecc-crypto-733599520912.europe-west1.run.app) — using the browser's native Web Crypto API

---

## Live demo

**https://rsa-ecc-crypto-733599520912.europe-west1.run.app**

| Tab | What it demonstrates |
|:--|:--|
| **RSA Encrypt / Decrypt** | Generate an RSA-OAEP key pair, encrypt a short message, decrypt it back |
| **RSA Sign / Verify** | Sign a message with RSA-PSS, verify, and see tampered messages rejected |
| **ECDSA Sign / Verify** | Sign and verify on P-256 or P-384 (64- or 96-byte IEEE P1363 signatures) |
| **ECDH Key Exchange** | Alice and Bob generate key pairs, exchange public keys, derive the same secret |
| **How It Works** | Formulas for both families, security-level comparison table, usage guidance |

All cryptography in the demo runs locally in your browser via `crypto.subtle`. Keys and messages never leave the page.

---

## Algorithms

| Primitive | Standard | Pure Python | Web Crypto | Details |
|:--|:--|:--|:--|:--|
| RSA-OAEP encryption | RFC 8017 §7.1 | ✓ | ✓ | SHA-256, MGF1-SHA256, CRT private-key exponentiation |
| RSA-PSS signatures | RFC 8017 §8.1 | ✓ | ✓ | SHA-256, MGF1-SHA256, 32-byte salt |
| ECDSA signatures | FIPS 186-5 | ✓ | ✓ | P-256, P-384, secp256k1; RFC 6979 deterministic nonces in Python |
| ECDH key agreement | SP 800-56A | ✓ | ✓ | P-256, P-384, secp256k1; raw x-coordinate secret |
| Key serialization | ASN.1 DER / PEM | ✓ | ✓ | SPKI public keys, PKCS#8 private keys, SEC1 EC keys |
| Primality / keygen | Miller–Rabin | ✓ | — | 1024–4096-bit RSA; rejection sampling for exact bit length |

**RFC 6979 test vector** (P-256, SHA-256, message `"sample"`): the implementation reproduces the published
`r`/`s` values exactly (see `tests/test_ecc.py`).

---

## Project layout

```
rsa-ecc-crypto/
├── src/crypto_system/
│   ├── rsa.py          # primality, keygen, RSA-OAEP, RSA-PSS
│   ├── ecc.py          # curve arithmetic, ECDSA + RFC 6979, ECDH, SEC1 points
│   ├── encoding.py     # ASN.1 DER writer/reader and PEM serialization
│   └── cli.py          # `crypto-system` command-line interface
├── web/                # live playground (vanilla HTML/CSS/JS + Web Crypto API)
│   ├── index.html
│   ├── css/style.css
│   └── js/{crypto-utils.js, app.js}
├── tests/              # 119 pytest tests
│   ├── test_rsa.py
│   ├── test_ecc.py
│   ├── test_encoding.py
│   └── test_cli.py
├── nginx/default.conf.template  # static server config for Cloud Run
├── Dockerfile          # nginx:alpine image serving web/
├── .github/workflows/  # ci.yml (lint + tests) and pages.yml (GitHub Pages)
├── pyproject.toml
├── Makefile
└── LICENSE
```

---

## Quick start

```bash
git clone https://github.com/2MathematiciansCode/rsa-ecc-crypto.git
cd rsa-ecc-crypto

uv venv --python 3.11
source .venv/bin/activate          # Windows: .venv\Scripts\activate
uv pip install -e ".[dev]"

pytest                             # 119 tests
python -m http.server 8080 --directory web   # http://localhost:8080
```

Or use the Makefile: `make install`, `make test`, `make lint`, `make serve`.

---

## Python library

```python
from crypto_system import (
    generate_rsa_keypair,
    rsa_oaep_encrypt,
    rsa_oaep_decrypt,
    rsa_pss_sign,
    rsa_pss_verify,
    rsa_public_key_to_pem,
    rsa_private_key_to_pem,
    P256,
    ECKeyPair,
)

# --- RSA ---
private_key, public_key = generate_rsa_keypair(2048)

ciphertext = rsa_oaep_encrypt(public_key, b"hello, post-quantum world")
assert rsa_oaep_decrypt(private_key, ciphertext) == b"hello, post-quantum world"

signature = rsa_pss_sign(private_key, b"important message")
assert rsa_pss_verify(public_key, b"important message", signature)

# Standard PEM output (loads in OpenSSL / cryptography)
public_pem = rsa_public_key_to_pem(public_key)      # -----BEGIN PUBLIC KEY-----
private_pem = rsa_private_key_to_pem(private_key)   # -----BEGIN PRIVATE KEY-----

# --- ECC ---
alice = ECKeyPair.generate(P256)
bob = ECKeyPair.generate(P256)

r, s = alice.sign(b"important message")
assert alice.verify(b"important message", (r, s))

shared_secret = alice.ecdh(bob.public_key)
assert shared_secret == bob.ecdh(alice.public_key)
```

### PEM interoperability

The `encoding` module reads and writes standard PEM structures, so keys round-trip with
`cryptography` / OpenSSL:

```python
from crypto_system import (
    ec_private_key_to_pem, ec_private_key_from_pem,
    rsa_private_key_to_pem, rsa_private_key_from_pem,
)
```

The test suite verifies both directions: keys generated here load in `cryptography`, and keys
generated by `cryptography` (PKCS#1, PKCS#8, SEC1, SPKI) parse here. Signatures, ciphertexts and
ECDH secrets are also cross-validated against `cryptography` for every supported curve.

---

## CLI

```bash
# RSA-OAEP encryption
crypto-system rsa keygen --bits 2048 --out keys/
crypto-system rsa encrypt --key keys/rsa_public.pem --text "hello"
crypto-system rsa decrypt --key keys/rsa_private.pem --ciphertext <base64>

# RSA-PSS signatures
crypto-system rsa sign --key keys/rsa_private.pem --text "hello"
crypto-system rsa verify --key keys/rsa_public.pem --text "hello" --signature <base64>

# ECDSA signatures (P-256, P-384, or secp256k1)
crypto-system ecc keygen --curve P-256 --out keys/
crypto-system ecc sign --key keys/ecc_private.pem --text "hello"
crypto-system ecc verify --key keys/ecc_public.pem --text "hello" --signature <base64>

# ECDH key agreement
crypto-system ecc ecdh --key alice_private.pem --peer bob_public.pem
```

`encrypt`, `sign`, and `verify` accept `--text`, `--in <file>`, or read from stdin.
`verify` prints `VALID`/`INVALID` and exits with code 0/1, so it composes in scripts.

---

## Testing

- **119 tests** across RSA, ECC, DER/PEM encoding, and the CLI (including subprocess end-to-end runs)
- **Known-answer test** for RFC 6979 (P-256, `"sample"`) reproduced exactly
- **Cross-library tests** against `cryptography` covering OAEP encrypt/decrypt both ways, PSS
  sign/verify both ways, ECDSA both ways on P-256/P-384/secp256k1, ECDH agreement, and PEM loads
- **Negative tests**: tampered ciphertexts, tampered messages/signatures, wrong keys, invalid
  curve points, malformed PEM, invalid base64, wrong key sizes
- **CI matrix**: Python 3.10, 3.11, 3.12; `black --check` + `ruff check` (including bandit-style
  `S` security rules) + `node --check` on the frontend JavaScript
- **Security CI**: `pip-audit` dependency audit, CodeQL static analysis (Python +
  JavaScript/TypeScript), Dependabot for pip/Actions/Docker, and secret scanning on the repo

```bash
pytest --tb=short        # run tests
python -m black --check src tests
python -m ruff check src tests
```

---

## Deployment

### Cloud Run (live demo)

The included `Dockerfile` serves `web/` through nginx on `$PORT` with gzip, security headers, and a
`/health` endpoint:

```bash
gcloud run deploy rsa-ecc-crypto --source . --region europe-west1 \
  --allow-unauthenticated --port 8080 --memory 256Mi --max-instances 2
```

Service URL: https://rsa-ecc-crypto-733599520912.europe-west1.run.app

### GitHub Pages

`.github/workflows/pages.yml` deploys the `web/` directory with `actions/deploy-pages` on every
push to `main`. Pages is configured with **Source: GitHub Actions**, so the site is live at
https://2mathematicianscode.github.io/rsa-ecc-crypto/.

---

## Security & hardening

See [SECURITY.md](SECURITY.md) for the full policy and threat model. Highlights:

- **Strict browser isolation**: the live demo has no backend and no third-party scripts. A strict
  Content-Security-Policy (`default-src 'self'`, `connect-src 'none'`, `form-action 'none'`,
  `base-uri 'none'`, `frame-ancestors 'none'`) is sent as nginx headers on Cloud Run and repeated
  in a `<meta>` tag for GitHub Pages. `connect-src 'none'` means keys cannot be exfiltrated over
  network requests even if code were injected. HSTS, COOP/CORP, `nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, `server_tokens off`, and
  GET/HEAD-only methods are also enforced by the server.
- **Input validation**: base64 is strictly decoded with a 1 MB cap; ciphertext and signature byte
  lengths are checked before any Web Crypto call; RSA-OAEP plaintext limits are enforced per key
  size; malformed PEM/points/scalars raise `ValueError`.
- **Crypto countermeasures**: RSA private-key operations use CRT plus **random blinding**; OAEP
  and PSS include randomized padding; ECDSA uses RFC 6979 deterministic nonces; hash comparisons
  use `hmac.compare_digest`.
- **Supply chain**: zero runtime dependencies in Python, no external frontend assets, least
  privilege workflow tokens, `pip-audit`, CodeQL, Dependabot, and secret scanning / push
  protection enabled on the repository.
- **AI-based attacks**: there are no AI/LLM features, prompts, or user-generated content in this
  project, so prompt-injection and model-exfiltration surfaces do not exist. Automated/AI-driven
  vulnerability discovery is addressed by the controls above and the public test suite; LLMs do not
  change the computational hardness assumptions of RSA or ECC. The real long-term risk to both is
  quantum computing (Shor's algorithm) — plan migration to ML-KEM/ML-DSA.
- **Known limits**: the pure-Python implementations are written for clarity and auditability
  (affine point arithmetic, straightforward OAEP/PSS) and are **not** side-channel hardened or
  independently audited. Use OpenSSL, `cryptography`, or libsodium for production cryptography.
  Never commit private keys — `keys/` and `*.pem` are git-ignored.

---

## License

MIT © Mahesh Solanki — see [LICENSE](LICENSE).
