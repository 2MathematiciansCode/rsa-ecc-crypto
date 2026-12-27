# Worked examples — RSA, ECC and the number theory behind them

This repository ships two runnable scripts that print every calculation:

```bash
python examples/rsa_worked_example.py
python examples/ecc_worked_example.py
```

All values below are **computed at runtime** by those scripts (and re-checked by
`tests/test_examples.py`). The same textbook RSA calculation is also available interactively in the
web app's **Number Theory** tab (implemented with JavaScript `BigInt`, no Web Crypto involved).

---

## 1. Number theory primitives

| Concept | Formula / algorithm | Where it is used |
|:--|:--|:--|
| Greatest common divisor | `extended_gcd(a, b)` returns `(g, x, y)` with `a·x + b·y = g` | RSA key generation, blinding, inverses |
| Modular inverse | `mod_inverse(a, m)` solves `a·x ≡ 1 (mod m)` | `d = e⁻¹ mod φ(n)`, point addition, ECDSA |
| Euler's totient | `φ(n) = n · Π(1 − 1/p)` | RSA key generation `φ(n) = (p−1)(q−1)` |
| Carmichael's λ | `λ(n) = lcm` of prime-power contributions | alternative exponent modulus |
| Chinese Remainder Theorem | combine `x ≡ r_i (mod m_i)` for coprime moduli | fast RSA decryption (CRT) |
| Legendre symbol | `(a/p) = a^((p−1)/2) mod p` ∈ {−1, 0, 1} | modular square roots |
| Tonelli–Shanks | square root modulo an odd prime | decompressing elliptic-curve points |
| Miller–Rabin | probabilistic primality test | RSA prime generation (`rsa.is_probable_prime`) |
| Trial division | factorisation for small integers | totient/λ, teaching examples |

Example from `extended_gcd(240, 46)`:

```
240·(−9) + 46·47 = 2 = gcd(240, 46)
```

Example from `mod_inverse(17, 3120)`: `17 · 2753 mod 3120 = 1`.

---

## 2. Textbook RSA — full encryption and decryption calculation

The classic small-number example (p = 61, q = 53, e = 17, message m = 65). Both the
Python example and the web **Number Theory** tab produce this trace:

```
Choose primes:      p = 61, q = 53
Modulus:            n = p * q = 61 * 53 = 3233
Euler's totient:    φ(n) = (p-1)(q-1) = 60 * 52 = 3120
Public exponent:    e = 17, gcd(e, φ(n)) = 1
Extended Euclid:    17*(-367) + 3120*2 = 1
Private exponent:   d = e⁻¹ mod φ(n) = 2753
  check:            e * d mod φ(n) = 1

Public key:         (n, e) = (3233, 17)
Private key:        (n, d) = (3233, 2753)
Plaintext:          m = 65
Encryption:         c = m^e mod n = 65^17 mod 3233 = 2790
Decryption:         m = c^d mod n = 2790^2753 mod 3233 = 65
```

Why it works:

- `e·d ≡ 1 (mod φ(n))`, so `(m^e)^d = m^(e·d) = m^(1 + k·φ(n)) ≡ m (mod n)` by Euler's theorem
  (for `gcd(m, n) = 1`; the Chinese Remainder Theorem covers the general case).
- Security comes from the difficulty of factoring `n = p·q` when `p` and `q` are large primes.

### Faster decryption with the Chinese Remainder Theorem

```
dp   = d mod (p-1) = 2753 mod 60 = 53
dq   = d mod (q-1) = 2753 mod 52 = 49
m1   = c^dp mod p  = 2790^53 mod 61 = 4
m2   = c^dq mod q  = 2790^49 mod 53 = 12
qinv = q⁻¹ mod p   = 38
h    = qinv*(m1-m2) mod p = 1
m    = m2 + h*q    = 12 + 1 * 53 = 65
```

`RSAPrivateKey._private_op` does exactly this (with random blinding) in the library.

> Textbook RSA is **not** safe for real use: it is deterministic and malleable.
> The library uses OAEP for encryption and PSS for signatures.

---

## 3. Letter-by-letter RSA: encrypting and decrypting `HELLO`

Using `p = 11`, `q = 13` → `n = 143`, `φ(n) = 120`, `e = 7`, `d = 103`
(with `e·d mod 120 = 1`):

```
letter     m     c = m^e mod n     m = c^d mod n   recovered
H          8                57                 8           H
E          5                47                 5           E
L         12                12                12           L
L         12                12                12           L
O         15               115                15           O
```

Each letter is encoded as `A = 1, …, Z = 26`, raised to `e` mod `n` to encrypt, and raised to `d`
mod `n` to decrypt. (`L = 12` is a fixed point here because `12^7 mod 143 = 12`.)

---

## 4. Real RSA: OAEP encryption and PSS signatures (2048-bit key)

`examples/rsa_worked_example.py` generates a fresh RSA-2048 key pair and prints the real
ciphertext and signature (base64). Example output:

```
Key:                RSA-2048, e = 65537
OAEP limit:         190 plaintext bytes for a 2048-bit key
Plaintext (59 bytes):  CryptoLab sample: RSA-OAEP encryption and RSA-PSS signature
Ciphertext (256 bytes, base64):
  <256 random-looking bytes encoded as 344 base64 characters>
Decrypted:          CryptoLab sample: RSA-OAEP encryption and RSA-PSS signature
RSA-OAEP round-trip: OK

RSA-PSS signature (256 bytes, base64):
  <256-byte signature, different on every run>
RSA-PSS verify:     True  [OK]
Tampered message:   False  [rejected, OK]
```

The ciphertext and signature change on every run because OAEP and PSS use fresh random padding.

---

## 5. Elliptic curves

### Toy curve over F₁₇

Curve `y² = x³ + 2x + 2 (mod 17)` with generator `G = (5, 1)` (order 19):

```
G = (5, 1):  y² = 1,  x³ + ax + b = 1  [on curve: True]
Doubling 2G: λ = (3x² + a)/(2y) mod 17 = 13; 2G = (6, 3)
Addition 3G = 2G + G: λ = (yG - y2G)/(xG - x2G) mod 17 = 2; 3G = (10, 6)

 1G = (5, 1)      4G = (3, 1)
 2G = (6, 3)      5G = (9, 16)
 3G = (10, 6)     6G = (16, 13)
19G = O (point at infinity)  [order of G is 19]
```

The point formulas in `crypto_system/ecc.py` are exactly these:

- Doubling: `λ = (3x₁² + a) · (2y₁)⁻¹ mod p`, `x₃ = λ² − 2x₁`, `y₃ = λ(x₁ − x₃) − y₁`
- Addition: `λ = (y₂ − y₁) · (x₂ − x₁)⁻¹ mod p`, `x₃ = λ² − x₁ − x₂`, `y₃ = λ(x₁ − x₃) − y₁`

### Toy ECDH over F₁₇

```
Alice: a = 7, A = aG = (0, 6)
Bob:   b = 5, B = bG = (9, 16)
Alice computes aB = 7B = (10, 11)
Bob   computes bA = 5A = (10, 11)
Shared secret (x-coordinate) = 10  [match: True]
```

Why: `a·B = a·(b·G) = (a·b)·G = (b·a)·G = b·(a·G) = b·A`.

### ECDSA on NIST P-256 (RFC 6979 test vector)

With private key `d`, message `"sample"`, SHA-256 digest `z`, deterministic nonce `k`:

```
d    = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721
Q.x  = 0x60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6
Q.y  = 0x7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299
z    = 0xaf2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf
r    = 0xefd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
s    = 0xf7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8
```

Verification steps computed by the script:

```
w   = s⁻¹ mod n
u1  = z·w mod n
u2  = r·w mod n
R   = u1·G + u2·Q
R.x mod n == r  ->  True  [signature VALID]
```

The full 256-bit values are printed when the script runs, and the result matches the published
RFC 6979 Appendix A.2.5 vector.

### ECDH on NIST P-256

Fresh random key pairs are generated each run; the script prints both private scalars, both public
points, and verifies that `dA·QB` and `dB·QA` give the same 32-byte x-coordinate.

---

## 6. Code map: math → implementation → use

| Math | Python (`src/crypto_system/`) | JavaScript (`web/js/app.js`) | Used by |
|:--|:--|:--|:--|
| gcd, extended Euclid | `number_theory.extended_gcd`, `gcd` | `bigExtendedGcd`, `bigGcd` | key generation, blinding, ECC ops |
| modular inverse | `number_theory.mod_inverse` | `bigModInverse` | RSA `d`, CRT, point add, ECDSA |
| Euler φ / Carmichael λ | `number_theory.euler_totient`, `carmichael_lambda` | — | RSA key generation / examples |
| CRT | `number_theory.chinese_remainder` | — (steps shown in lab) | RSA private-key operation |
| Legendre + Tonelli–Shanks | `number_theory.legendre_symbol`, `mod_sqrt` | — | SEC1 point decompression |
| Miller–Rabin | `rsa.is_probable_prime` | `bigIsProbablePrime` | RSA primes, lab validation |
| modular exponentiation | `pow` | `bigIntPow` | encryption, signing, verification |

Try it live: https://rsa-ecc-crypto-733599520912.europe-west1.run.app → **Number Theory** tab.
