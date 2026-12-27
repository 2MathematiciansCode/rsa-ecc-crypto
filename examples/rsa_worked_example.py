#!/usr/bin/env python3
"""Worked RSA examples: number theory, textbook RSA, and real OAEP/PSS.

Every value is computed at runtime - nothing in the printed calculations is
hardcoded output. Run from the repository root:

    python examples/rsa_worked_example.py
"""

from __future__ import annotations

import base64
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from crypto_system import (  # noqa: E402
    generate_rsa_keypair,
    rsa_oaep_decrypt,
    rsa_oaep_encrypt,
    rsa_pss_sign,
    rsa_pss_verify,
)
from crypto_system.number_theory import (  # noqa: E402
    chinese_remainder,
    euler_totient,
    extended_gcd,
    mod_inverse,
)


def heading(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def number_theory_demo() -> None:
    heading("1. Number-theory toolkit")
    g, x, y = extended_gcd(240, 46)
    print(f"extended_gcd(240, 46) = (g={g}, x={x}, y={y})")
    print(f"  check: 240*({x}) + 46*({y}) = {240 * x + 46 * y} = gcd(240, 46)")

    inverse = mod_inverse(17, 3120)
    print(f"\nmod_inverse(17, 3120) = {inverse}")
    print(f"  check: 17 * {inverse} mod 3120 = {(17 * inverse) % 3120}")

    phi = euler_totient(61 * 53)
    print(f"\neuler_totient(61 * 53) = φ(3233) = {phi}")

    crt_value, crt_modulus = chinese_remainder([(4, 61), (12, 53)])
    print(f"chinese_remainder([(4, 61), (12, 53)]) = {crt_value} (mod {crt_modulus})")
    print(f"  check: 65 mod 61 = {65 % 61}, 65 mod 53 = {65 % 53} -> x = {crt_value}")


def textbook_rsa() -> None:
    heading("2. Textbook RSA: full encryption and decryption calculation")
    p, q, e = 61, 53, 17
    n = p * q
    phi = (p - 1) * (q - 1)
    g, x, y = extended_gcd(e, phi)
    d = mod_inverse(e, phi)
    message = 65

    print(f"Choose primes:      p = {p}, q = {q}")
    print(f"Modulus:            n = p * q = {p} * {q} = {n}")
    print(f"Euler's totient:    φ(n) = (p-1)(q-1) = {p - 1} * {q - 1} = {phi}")
    print(f"Public exponent:    e = {e}, gcd(e, φ(n)) = {g}")
    print(f"Extended Euclid:    {e}*{x} + {phi}*{y} = {e * x + phi * y}")
    print(f"Private exponent:   d = e⁻¹ mod φ(n) = {d}")
    print(f"  check:            e * d mod φ(n) = {(e * d) % phi}")

    ciphertext = pow(message, e, n)
    recovered = pow(ciphertext, d, n)
    assert ciphertext == 2790
    assert recovered == message

    print()
    print(f"Public key:         (n, e) = ({n}, {e})")
    print(f"Private key:        (n, d) = ({n}, {d})")
    print(f"Plaintext:          m = {message}")
    print(f"Encryption:         c = m^e mod n = {message}^{e} mod {n} = {ciphertext}")
    print(f"Decryption:         m = c^d mod n = {ciphertext}^{d} mod {n} = {recovered}")
    print(f"Result:             decrypted value {recovered} matches plaintext {message}  [OK]")

    # CRT-accelerated decryption: m1 = c^dp mod p, m2 = c^dq mod q, combine mod n.
    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = mod_inverse(q, p)
    m1 = pow(ciphertext, dp, p)
    m2 = pow(ciphertext, dq, q)
    h = (qinv * (m1 - m2)) % p
    crt_message = m2 + h * q
    assert crt_message == message
    print()
    print("Faster decryption with the Chinese Remainder Theorem:")
    print(f"  dp   = d mod (p-1) = {d} mod {p - 1} = {dp}")
    print(f"  dq   = d mod (q-1) = {d} mod {q - 1} = {dq}")
    print(f"  m1   = c^dp mod p  = {ciphertext}^{dp} mod {p} = {m1}")
    print(f"  m2   = c^dq mod q  = {ciphertext}^{dq} mod {q} = {m2}")
    print(f"  qinv = q⁻¹ mod p   = {qinv}")
    print(f"  h    = qinv*(m1-m2) mod p = {h}")
    print(f"  m    = m2 + h*q    = {m2} + {h} * {q} = {crt_message}  [OK]")


def letter_by_letter_rsa() -> None:
    heading("3. Letter-by-letter RSA: encrypting and decrypting 'HELLO'")
    p, q, e = 11, 13, 7
    n = p * q
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    print(f"p = {p}, q = {q} -> n = {n}, φ(n) = {phi}")
    print(f"e = {e}, d = e⁻¹ mod φ(n) = {d}  (check e*d mod φ(n) = {(e * d) % phi})")
    print()
    print(f"{'letter':<8}{'m':>4}{'c = m^e mod n':>18}{'m = c^d mod n':>18}{'recovered':>12}")

    plaintext = "HELLO"
    recovered_letters = []
    for character in plaintext:
        m = ord(character) - ord("A") + 1
        c = pow(m, e, n)
        decrypted = pow(c, d, n)
        recovered_character = chr(decrypted + ord("A") - 1)
        recovered_letters.append(recovered_character)
        print(f"{character:<8}{m:>4}{c:>18}{decrypted:>18}{recovered_character:>12}")

    recovered = "".join(recovered_letters)
    assert recovered == plaintext
    print()
    print(f"Message '{plaintext}' -> ciphertext numbers -> decrypted '{recovered}'  [OK]")


def real_rsa_oaep() -> None:
    heading("4. Real RSA with a 2048-bit key: OAEP encryption and PSS signatures")
    private_key, public_key = generate_rsa_keypair(2048)
    message = b"CryptoLab sample: RSA-OAEP encryption and RSA-PSS signature"

    ciphertext = rsa_oaep_encrypt(public_key, message)
    recovered = rsa_oaep_decrypt(private_key, ciphertext)
    assert recovered == message

    max_length = public_key.key_size_bytes - 2 * 32 - 2
    print(f"Key:                RSA-{public_key.key_size_bits}, e = {public_key.e}")
    print(f"n (hex, first 20):  {hex(public_key.n)[:22]}...")
    print(
        f"OAEP limit:         {max_length} plaintext bytes for a {public_key.key_size_bits}-bit key"
    )
    print(f"Plaintext ({len(message)} bytes):  {message.decode()}")
    print(f"Ciphertext ({len(ciphertext)} bytes, base64):")
    print(f"  {base64.b64encode(ciphertext).decode()}")
    print(f"Decrypted:          {recovered.decode()}")
    print("RSA-OAEP round-trip: OK")

    signature = rsa_pss_sign(private_key, message)
    valid = rsa_pss_verify(public_key, message, signature)
    tampered_valid = rsa_pss_verify(public_key, message + b"!", signature)
    assert valid and not tampered_valid
    print()
    print(f"RSA-PSS signature ({len(signature)} bytes, base64):")
    print(f"  {base64.b64encode(signature).decode()}")
    print(f"RSA-PSS verify:     {valid}  [OK]")
    print(f"Tampered message:   {tampered_valid}  [rejected, OK]")


def main() -> int:
    print("CryptoLab - RSA worked examples")
    number_theory_demo()
    textbook_rsa()
    letter_by_letter_rsa()
    real_rsa_oaep()
    print()
    print("All RSA worked examples completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
