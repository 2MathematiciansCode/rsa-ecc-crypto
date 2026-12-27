"""Elliptic-curve cryptography: ECDSA signatures and ECDH key agreement.

Pure-Python implementation over short Weierstrass curves ``y^2 = x^3 + a*x + b``
in prime fields. Supported curves: NIST P-256, NIST P-384, secp256k1.

- ECDSA (FIPS 186-5) with RFC 6979 deterministic nonces (HMAC-DRBG) so that
  signing never relies on a random number generator at signing time.
- ECDH (NIST SP 800-56A) returning the raw x-coordinate of ``d * Q``.

The arithmetic is written for clarity and auditability (affine coordinates),
not for side-channel resistance. Production systems should use a hardened
library such as OpenSSL / libsodium.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class Curve:
    """Short Weierstrass curve parameters over F_p."""

    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int
    hash_name: str = "sha256"
    oid: str = ""

    @property
    def byte_len(self) -> int:
        """Size in bytes of a field element (and of a scalar)."""
        return (self.p.bit_length() + 7) // 8

    @property
    def g(self) -> Point:
        return Point(self, self.gx, self.gy)

    @property
    def is_valid(self) -> bool:
        """Check the curve parameters and generator."""
        return (
            self.p > 3
            and self.p % 4 == 3
            and (4 * pow(self.a, 3, self.p) + 27 * pow(self.b, 2, self.p)) % self.p != 0
            and self.g.on_curve()
            and scalar_mult(self.n, self.g).is_infinity
        )


P256 = Curve(
    name="P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    hash_name="sha256",
    oid="1.2.840.10045.3.1.7",
)

P384 = Curve(
    name="P-384",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    a=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    hash_name="sha384",
    oid="1.3.132.0.34",
)

SECP256K1 = Curve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    hash_name="sha256",
    oid="1.3.132.0.10",
)

CURVES: dict[str, Curve] = {curve.name: curve for curve in (P256, P384, SECP256K1)}


@dataclass(frozen=True)
class Point:
    """Affine point on a curve. Infinity is represented by ``x = y = None``."""

    curve: Curve
    x: int | None
    y: int | None

    @property
    def is_infinity(self) -> bool:
        return self.x is None

    def on_curve(self) -> bool:
        if self.is_infinity:
            return True
        assert self.x is not None and self.y is not None
        if not (0 <= self.x < self.curve.p and 0 <= self.y < self.curve.p):
            return False
        return (
            self.y * self.y - (self.x * self.x * self.x + self.curve.a * self.x + self.curve.b)
        ) % (self.curve.p) == 0

    def __add__(self, other: Point) -> Point:
        if self.curve != other.curve:
            raise ValueError("Cannot add points on different curves")
        if self.is_infinity:
            return other
        if other.is_infinity:
            return self
        assert self.x is not None and self.y is not None
        assert other.x is not None and other.y is not None
        p = self.curve.p
        if self.x == other.x:
            if (self.y + other.y) % p == 0:
                return Point(self.curve, None, None)  # P + (-P) = O
            # Point doubling: lambda = (3*x^2 + a) / (2*y)
            lam = (3 * self.x * self.x + self.curve.a) * pow(2 * self.y, -1, p) % p
        else:
            lam = (other.y - self.y) * pow(other.x - self.x, -1, p) % p
        x3 = (lam * lam - self.x - other.x) % p
        y3 = (lam * (self.x - x3) - self.y) % p
        return Point(self.curve, x3, y3)

    def __neg__(self) -> Point:
        if self.is_infinity:
            return self
        assert self.y is not None
        return Point(self.curve, self.x, (-self.y) % self.curve.p)

    def __sub__(self, other: Point) -> Point:
        return self + (-other)


def scalar_mult(k: int, point: Point) -> Point:
    """Return ``k * point`` using binary double-and-add."""
    if k < 0:
        return scalar_mult(-k, -point)
    result = Point(point.curve, None, None)
    addend = point
    while k:
        if k & 1:
            result = result + addend
        addend = addend + addend
        k >>= 1
    return result


def is_valid_public_key(point: Point) -> bool:
    """Return True if the point is on the curve and not the point at infinity."""
    return not point.is_infinity and point.on_curve()


# ---------------------------------------------------------------------------
# Point serialization (SEC1 uncompressed / compressed)
# ---------------------------------------------------------------------------


def serialize_point(point: Point, *, compressed: bool = False) -> bytes:
    """Serialize a point per SEC1: ``04||x||y`` (uncompressed) or ``02/03||x``."""
    if not is_valid_public_key(point):
        raise ValueError("Invalid public key point")
    assert point.x is not None and point.y is not None
    size = point.curve.byte_len
    x_bytes = point.x.to_bytes(size, "big")
    if compressed:
        prefix = b"\x02" if point.y % 2 == 0 else b"\x03"
        return prefix + x_bytes
    return b"\x04" + x_bytes + point.y.to_bytes(size, "big")


def deserialize_point(curve: Curve, data: bytes) -> Point:
    """Parse a SEC1-compressed or uncompressed point and validate it."""
    size = curve.byte_len
    if len(data) == 1 + size and data[0] in (0x02, 0x03):
        x = int.from_bytes(data[1:], "big")
        if x >= curve.p:
            raise ValueError("Point x-coordinate out of range")
        rhs = (x * x * x + curve.a * x + curve.b) % curve.p
        # All supported curves have p % 4 == 3, so the square root is simple.
        y = pow(rhs, (curve.p + 1) // 4, curve.p)
        if (y * y) % curve.p != rhs:
            raise ValueError("Point is not on the curve")
        if (y % 2 == 0) != (data[0] == 0x02):
            y = curve.p - y
        point = Point(curve, x, y)
    elif len(data) == 1 + 2 * size and data[0] == 0x04:
        x = int.from_bytes(data[1 : 1 + size], "big")
        y = int.from_bytes(data[1 + size :], "big")
        point = Point(curve, x, y)
    else:
        raise ValueError("Unsupported SEC1 point encoding")
    if not point.on_curve():
        raise ValueError("Point is not on the curve")
    return point


# ---------------------------------------------------------------------------
# RFC 6979 deterministic nonce generation (HMAC-DRBG)
# ---------------------------------------------------------------------------


def _bits2int(data: bytes, qlen: int) -> int:
    value = int.from_bytes(data, "big")
    excess = len(data) * 8 - qlen
    if excess > 0:
        value >>= excess
    return value


def _int2octets(value: int, rlen: int) -> bytes:
    return value.to_bytes(rlen, "big")


def _bits2octets(data: bytes, q: int, qlen: int, rlen: int) -> bytes:
    z1 = _bits2int(data, qlen)
    return _int2octets(z1 % q, rlen)


def _rfc6979_nonces(private_key: int, digest: bytes, curve: Curve):
    """Yield candidate nonces per RFC 6979 section 3.2 (HMAC-DRBG)."""
    q = curve.n
    qlen = q.bit_length()
    rlen = (qlen + 7) // 8
    hlen = len(digest)  # digest produced by the curve's hash function

    x = _int2octets(private_key, rlen)
    h1 = _bits2octets(digest, q, qlen, rlen)

    v = b"\x01" * hlen
    k = b"\x00" * hlen
    k = hmac.new(k, v + b"\x00" + x + h1, curve.hash_name).digest()
    v = hmac.new(k, v, curve.hash_name).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, curve.hash_name).digest()
    v = hmac.new(k, v, curve.hash_name).digest()

    while True:
        t = b""
        while len(t) < rlen:
            v = hmac.new(k, v, curve.hash_name).digest()
            t += v
        candidate = _bits2int(t, qlen)
        if 1 <= candidate < q:
            yield candidate
        k = hmac.new(k, v + b"\x00", curve.hash_name).digest()
        v = hmac.new(k, v, curve.hash_name).digest()


# ---------------------------------------------------------------------------
# ECDSA
# ---------------------------------------------------------------------------


def _hash_message(message: bytes, curve: Curve) -> bytes:
    return hashlib.new(curve.hash_name, message).digest()


def sign_ecdsa(private_key: int, message: bytes, curve: Curve = P256) -> tuple[int, int]:
    """Sign ``message`` with ECDSA using a deterministic RFC 6979 nonce."""
    if not (1 <= private_key < curve.n):
        raise ValueError("Private key out of range")
    digest = _hash_message(message, curve)
    z = _bits2int(digest, curve.n.bit_length())
    for k in _rfc6979_nonces(private_key, digest, curve):
        point = scalar_mult(k, curve.g)
        if point.is_infinity or point.x is None:
            continue
        r = point.x % curve.n
        if r == 0:
            continue
        s = (pow(k, -1, curve.n) * (z + r * private_key)) % curve.n
        if s == 0:
            continue
        return r, s
    raise RuntimeError("Unable to produce an ECDSA signature")  # pragma: no cover


def verify_ecdsa(
    public_key: Point, message: bytes, signature: tuple[int, int], curve: Curve | None = None
) -> bool:
    """Verify an ECDSA signature ``(r, s)`` over ``message``."""
    curve = curve or public_key.curve
    if public_key.curve != curve or not is_valid_public_key(public_key):
        return False
    r, s = signature
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    digest = _hash_message(message, curve)
    z = _bits2int(digest, curve.n.bit_length())
    w = pow(s, -1, curve.n)
    u1 = (z * w) % curve.n
    u2 = (r * w) % curve.n
    point = scalar_mult(u1, curve.g) + scalar_mult(u2, public_key)
    if point.is_infinity or point.x is None:
        return False
    return point.x % curve.n == r


def signature_to_bytes(r: int, s: int, curve: Curve) -> bytes:
    """Encode ``(r, s)`` as fixed-width ``r || s`` (IEEE P1363 format)."""
    size = (curve.n.bit_length() + 7) // 8
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def signature_from_bytes(data: bytes, curve: Curve) -> tuple[int, int]:
    """Decode a fixed-width ``r || s`` signature."""
    size = (curve.n.bit_length() + 7) // 8
    if len(data) != 2 * size:
        raise ValueError(f"Expected {2 * size} signature bytes, got {len(data)}")
    return int.from_bytes(data[:size], "big"), int.from_bytes(data[size:], "big")


# ---------------------------------------------------------------------------
# ECDH
# ---------------------------------------------------------------------------


def ecdh(private_key: int, peer_public_key: Point) -> bytes:
    """Derive the ECDH shared secret (raw x-coordinate) as fixed-width bytes."""
    curve = peer_public_key.curve
    if not (1 <= private_key < curve.n):
        raise ValueError("Private key out of range")
    if not is_valid_public_key(peer_public_key):
        raise ValueError("Invalid peer public key")
    shared = scalar_mult(private_key, peer_public_key)
    if shared.is_infinity or shared.x is None:
        raise ValueError("ECDH produced the point at infinity")
    return shared.x.to_bytes(curve.byte_len, "big")


# ---------------------------------------------------------------------------
# Key pairs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ECKeyPair:
    """An elliptic-curve key pair (usable for both ECDSA and ECDH)."""

    curve: Curve
    private_key: int
    public_key: Point

    @classmethod
    def generate(cls, curve: Curve = P256) -> ECKeyPair:
        private_key = secrets.randbelow(curve.n - 1) + 1
        public_key = scalar_mult(private_key, curve.g)
        return cls(curve=curve, private_key=private_key, public_key=public_key)

    @classmethod
    def from_private_key(cls, private_key: int, curve: Curve = P256) -> ECKeyPair:
        if not (1 <= private_key < curve.n):
            raise ValueError("Private key out of range")
        return cls(
            curve=curve, private_key=private_key, public_key=scalar_mult(private_key, curve.g)
        )

    def sign(self, message: bytes) -> tuple[int, int]:
        return sign_ecdsa(self.private_key, message, self.curve)

    def sign_bytes(self, message: bytes) -> bytes:
        return signature_to_bytes(*self.sign(message), self.curve)

    def verify(self, message: bytes, signature: tuple[int, int]) -> bool:
        return verify_ecdsa(self.public_key, message, signature, self.curve)

    def ecdh(self, peer_public_key: Point) -> bytes:
        return ecdh(self.private_key, peer_public_key)
