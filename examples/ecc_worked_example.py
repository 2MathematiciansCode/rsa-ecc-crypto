#!/usr/bin/env python3
"""Worked elliptic-curve examples: point arithmetic, ECDSA, and ECDH.

Every value is computed at runtime. Run from the repository root:

    python examples/ecc_worked_example.py
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from crypto_system.ecc import (  # noqa: E402
    P256,
    Curve,
    ECKeyPair,
    scalar_mult,
    sign_ecdsa,
    verify_ecdsa,
)
from crypto_system.number_theory import mod_inverse  # noqa: E402

# A small teaching curve over F_17: y^2 = x^3 + 2x + 2, generator G = (5, 1).
TOY_CURVE = Curve(name="toy F_17", p=17, a=2, b=2, gx=5, gy=1, n=19)


def heading(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def toy_point_arithmetic() -> None:
    heading("1. Elliptic-curve point arithmetic over F_17")
    curve = TOY_CURVE
    gx, gy = curve.gx, curve.gy
    lhs = (gy * gy) % curve.p
    rhs = (gx**3 + curve.a * gx + curve.b) % curve.p
    print(f"Curve: y^2 = x^3 + {curve.a}x + {curve.b}  (mod {curve.p})")
    print(
        f"Generator G = ({gx}, {gy}):  y^2 = {lhs},  x^3 + ax + b = {rhs}  [on curve: {lhs == rhs}]"
    )
    assert lhs == rhs

    # Doubling: lambda = (3*x1^2 + a) / (2*y1) mod p
    lam2 = (3 * gx * gx + curve.a) * mod_inverse(2 * gy, curve.p) % curve.p
    x2 = (lam2 * lam2 - 2 * gx) % curve.p
    y2 = (lam2 * (gx - x2) - gy) % curve.p
    point2 = scalar_mult(2, curve.g)
    assert (x2, y2) == (point2.x, point2.y)
    print(f"Doubling 2G: λ = (3x² + a)/(2y) mod {curve.p} = {lam2}; 2G = ({point2.x}, {point2.y})")

    # Addition: lambda = (y2 - y1) / (x2 - x1) mod p
    lam3 = (gy - point2.y) * mod_inverse(gx - point2.x, curve.p) % curve.p
    x3 = (lam3 * lam3 - point2.x - gx) % curve.p
    y3 = (lam3 * (point2.x - x3) - point2.y) % curve.p
    point3 = scalar_mult(3, curve.g)
    assert (x3, y3) == (point3.x, point3.y)
    print(
        f"Addition 3G = 2G + G: λ = (yG - y2G)/(xG - x2G) mod {curve.p} = {lam3}; 3G = ({point3.x}, {point3.y})"
    )

    print()
    print("Multiples of G:")
    for k in range(1, 7):
        point = scalar_mult(k, curve.g)
        print(f"  {k:>2}G = ({point.x}, {point.y})")
    order_point = scalar_mult(curve.n, curve.g)
    assert order_point.is_infinity
    print(f"  {curve.n}G = O (point at infinity)  [order of G is {curve.n}]")


def toy_ecdh() -> None:
    heading("2. Toy ECDH over F_17: why both sides get the same secret")
    curve = TOY_CURVE
    alice_private, bob_private = 7, 5
    alice_public = scalar_mult(alice_private, curve.g)
    bob_public = scalar_mult(bob_private, curve.g)
    alice_shared = scalar_mult(alice_private, bob_public)
    bob_shared = scalar_mult(bob_private, alice_public)
    assert alice_shared == bob_shared

    print(f"Alice: a = {alice_private}, A = aG = ({alice_public.x}, {alice_public.y})")
    print(f"Bob:   b = {bob_private}, B = bG = ({bob_public.x}, {bob_public.y})")
    print(f"Alice computes aB = {alice_private}B = ({alice_shared.x}, {alice_shared.y})")
    print(f"Bob   computes bA = {bob_private}A = ({bob_shared.x}, {bob_shared.y})")
    print(f"Shared secret (x-coordinate) = {alice_shared.x}  [match: {alice_shared == bob_shared}]")


def p256_ecdsa() -> None:
    heading("3. ECDSA on NIST P-256: signature and verification calculation")
    curve = P256
    private_key = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    message = b"sample"
    keypair = ECKeyPair.from_private_key(private_key, curve)
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    r, s = sign_ecdsa(private_key, message, curve)

    print("RFC 6979 test vector (NIST P-256, SHA-256, message 'sample'):")
    print(f"  d    = 0x{private_key:064x}")
    print(f"  Q.x  = 0x{keypair.public_key.x:064x}")
    print(f"  Q.y  = 0x{keypair.public_key.y:064x}")
    print(f"  z    = SHA-256('sample') = 0x{z:064x}")
    print(f"  r    = 0x{r:064x}")
    print(f"  s    = 0x{s:064x}")

    # Verification: w = s^-1 mod n, u1 = z*w mod n, u2 = r*w mod n,
    # R = u1*G + u2*Q, accept iff R.x mod n == r.
    n = curve.n
    w = mod_inverse(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    point = scalar_mult(u1, curve.g) + scalar_mult(u2, keypair.public_key)
    assert not point.is_infinity and point.x is not None
    valid = verify_ecdsa(keypair.public_key, message, (r, s), curve)
    assert valid and (point.x % n) == r

    print()
    print("Verification calculation:")
    print(f"  w    = s⁻¹ mod n = 0x{w:064x}")
    print(f"  u1   = z*w mod n = 0x{u1:064x}")
    print(f"  u2   = r*w mod n = 0x{u2:064x}")
    print("  R    = u1*G + u2*Q:")
    print(f"  R.x  = 0x{point.x:064x}")
    print(f"  R.y  = 0x{point.y:064x}")
    print(f"  R.x mod n == r -> {point.x % n == r}  [signature VALID]")

    tampered_valid = verify_ecdsa(keypair.public_key, b"sample!", (r, s), curve)
    assert not tampered_valid
    print(f"  Tampered message 'sample!' -> valid = {tampered_valid}  [rejected, OK]")


def p256_ecdh() -> None:
    heading("4. ECDH on NIST P-256: key agreement with real keys")
    curve = P256
    alice = ECKeyPair.generate(curve)
    bob = ECKeyPair.generate(curve)
    alice_secret = alice.ecdh(bob.public_key)
    bob_secret = bob.ecdh(alice.public_key)
    assert alice_secret == bob_secret

    print(f"Alice private dA = 0x{alice.private_key:064x}")
    print(f"Alice public QA  = (0x{alice.public_key.x:064x},")
    print(f"                    0x{alice.public_key.y:064x})")
    print(f"Bob private dB   = 0x{bob.private_key:064x}")
    print(f"Bob public QB    = (0x{bob.public_key.x:064x},")
    print(f"                    0x{bob.public_key.y:064x})")
    print()
    print("Shared secret = x-coordinate of dA*QB = dB*QA (32 bytes):")
    print(f"  {alice_secret.hex()}")
    print(f"Alice and Bob agree: {alice_secret == bob_secret}  [OK]")


def main() -> int:
    print("CryptoLab - elliptic-curve worked examples")
    toy_point_arithmetic()
    toy_ecdh()
    p256_ecdsa()
    p256_ecdh()
    print()
    print("All ECC worked examples completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
