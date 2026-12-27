"""RSA-OAEP encryption and RSA-PSS signatures (RFC 8017), pure Python.

The RSA primitives use the Chinese Remainder Theorem for private-key
operations. Padding follows RFC 8017 with SHA-256:

- ``rsa_oaep_encrypt`` / ``rsa_oaep_decrypt`` — EME-OAEP (section 7.1)
- ``rsa_pss_sign`` / ``rsa_pss_verify`` — EMSA-PSS with a 32-byte salt (section 8.1)

Only standard-library modules are used. As with :mod:`crypto_system.ecc`,
this implementation favours clarity over side-channel resistance; for
production use prefer a hardened library.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from .number_theory import chinese_remainder, gcd, mod_inverse

_HASH = hashlib.sha256
_HLEN = 32  # SHA-256 digest length in bytes

_SMALL_PRIMES = (
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
    43,
    47,
    53,
    59,
    61,
    67,
    71,
    73,
    79,
    83,
    89,
    97,
    101,
    103,
    107,
    109,
    113,
    127,
    131,
    137,
    139,
    149,
    151,
    157,
    163,
    167,
    173,
    179,
    181,
    191,
    193,
    197,
    199,
    211,
    223,
    227,
    229,
    233,
    239,
    241,
    251,
)


# ---------------------------------------------------------------------------
# Primality testing and prime generation
# ---------------------------------------------------------------------------


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a random odd prime with exactly ``bits`` bits."""
    if bits < 16:
        raise ValueError("Prime size must be at least 16 bits")
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def key_size_bits(self) -> int:
        return self.n.bit_length()

    @property
    def key_size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self.n, self.e)

    @property
    def key_size_bits(self) -> int:
        return self.n.bit_length()

    def _private_op(self, value: int) -> int:
        """Private-key exponentiation using CRT with RSA blinding (RSAEP/RSADP).

        A random unit ``blind`` is multiplied into the input (raised to ``e``)
        and removed from the output afterwards, so the private exponentiation
        never runs directly on attacker-controlled values. This is a standard
        countermeasure against timing and adaptive chosen-ciphertext attacks.
        """
        if not 0 <= value < self.n:
            raise ValueError("Value representative out of range")
        while True:
            blind = secrets.randbelow(self.n - 2) + 2
            if gcd(blind, self.n) == 1:
                break
        blinded = (value * pow(blind, self.e, self.n)) % self.n
        m1 = pow(blinded, self.d % (self.p - 1), self.p)
        m2 = pow(blinded, self.d % (self.q - 1), self.q)
        blinded_result, _ = chinese_remainder([(m1, self.p), (m2, self.q)])
        return (blinded_result * mod_inverse(blind, self.n)) % self.n

    def _public_op(self, value: int) -> int:
        return pow(value, self.e, self.n)


def generate_rsa_keypair(
    key_size: int = 2048, e: int = 65537
) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate an RSA key pair of ``key_size`` bits."""
    if key_size < 1024:
        raise ValueError("RSA key size must be at least 1024 bits")
    if key_size % 8 != 0:
        raise ValueError("RSA key size must be a multiple of 8 bits")
    if e < 3 or e % 2 == 0:
        raise ValueError("Public exponent must be an odd integer >= 3")

    half = key_size // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        if p < q:
            p, q = q, p
        n = p * q
        if n.bit_length() != key_size:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue
        d = mod_inverse(e, phi)
        return RSAPrivateKey(n=n, e=e, d=d, p=p, q=q), RSAPublicKey(n=n, e=e)


# ---------------------------------------------------------------------------
# MGF1 and OAEP (RFC 8017 section 7.1)
# ---------------------------------------------------------------------------


def _mgf1(seed: bytes, length: int) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < length:
        output += _HASH(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(output[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def rsa_oaep_encrypt(public_key: RSAPublicKey, message: bytes, label: bytes = b"") -> bytes:
    """Encrypt ``message`` with RSAES-OAEP using SHA-256."""
    k = public_key.key_size_bytes
    max_length = k - 2 * _HLEN - 2
    if len(message) > max_length:
        raise ValueError(
            f"Message too long for RSA-OAEP: {len(message)} bytes > {max_length} bytes "
            f"(max for a {public_key.key_size_bits}-bit key)"
        )
    l_hash = _HASH(label).digest()
    padding = b"\x00" * (k - len(message) - 2 * _HLEN - 2)
    db = l_hash + padding + b"\x01" + message
    seed = secrets.token_bytes(_HLEN)
    masked_db = _xor(db, _mgf1(seed, k - _HLEN - 1))
    masked_seed = _xor(seed, _mgf1(masked_db, _HLEN))
    encoded = b"\x00" + masked_seed + masked_db
    message_int = int.from_bytes(encoded, "big")
    if message_int >= public_key.n:
        raise ValueError("Encoded message representative out of range")
    ciphertext_int = pow(message_int, public_key.e, public_key.n)
    return ciphertext_int.to_bytes(k, "big")


def rsa_oaep_decrypt(private_key: RSAPrivateKey, ciphertext: bytes, label: bytes = b"") -> bytes:
    """Decrypt an RSAES-OAEP ciphertext. Raises ``ValueError`` on bad padding."""
    k = (private_key.n.bit_length() + 7) // 8
    if len(ciphertext) != k:
        raise ValueError("Ciphertext length does not match key size")
    ciphertext_int = int.from_bytes(ciphertext, "big")
    if ciphertext_int >= private_key.n:
        raise ValueError("Ciphertext representative out of range")
    message_int = private_key._private_op(ciphertext_int)
    encoded = message_int.to_bytes(k, "big")
    if encoded[0] != 0:
        raise ValueError("Invalid OAEP padding")
    masked_seed = encoded[1 : 1 + _HLEN]
    masked_db = encoded[1 + _HLEN :]
    seed = _xor(masked_seed, _mgf1(masked_db, _HLEN))
    db = _xor(masked_db, _mgf1(seed, k - _HLEN - 1))
    l_hash = _HASH(label).digest()
    if not hmac.compare_digest(db[:_HLEN], l_hash):
        raise ValueError("Invalid OAEP padding")
    rest = db[_HLEN:]
    try:
        separator = rest.index(b"\x01")
    except ValueError as exc:
        raise ValueError("Invalid OAEP padding") from exc
    if any(rest[:separator]):
        raise ValueError("Invalid OAEP padding")
    return rest[separator + 1 :]


# ---------------------------------------------------------------------------
# PSS (RFC 8017 section 8.1)
# ---------------------------------------------------------------------------


def _pss_em_bits(n: int) -> tuple[int, int]:
    bits = n.bit_length() - 1
    return bits, (bits + 7) // 8


def rsa_pss_sign(private_key: RSAPrivateKey, message: bytes, salt_length: int = _HLEN) -> bytes:
    """Sign ``message`` with RSASSA-PSS (SHA-256, MGF1-SHA-256)."""
    k = (private_key.n.bit_length() + 7) // 8
    em_bits, em_len = _pss_em_bits(private_key.n)
    if em_len < _HLEN + salt_length + 2:
        raise ValueError("Key too small for RSA-PSS with the requested salt length")
    m_hash = _HASH(message).digest()
    salt = secrets.token_bytes(salt_length)
    h = _HASH(b"\x00" * 8 + m_hash + salt).digest()
    ps = b"\x00" * (em_len - salt_length - _HLEN - 2)
    db = ps + b"\x01" + salt
    masked_db = bytearray(_xor(db, _mgf1(h, em_len - _HLEN - 1)))
    unused_bits = 8 * em_len - em_bits
    if unused_bits:
        masked_db[0] &= 0xFF >> unused_bits
    encoded = bytes(masked_db) + h + b"\xbc"
    signature_int = private_key._private_op(int.from_bytes(encoded, "big"))
    return signature_int.to_bytes(k, "big")


def rsa_pss_verify(
    public_key: RSAPublicKey, message: bytes, signature: bytes, salt_length: int = _HLEN
) -> bool:
    """Verify an RSASSA-PSS signature. Returns True only for a valid signature."""
    k = (public_key.n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    signature_int = int.from_bytes(signature, "big")
    if signature_int >= public_key.n:
        return False
    message_int = pow(signature_int, public_key.e, public_key.n)
    em_bits, em_len = _pss_em_bits(public_key.n)
    if em_len < _HLEN + salt_length + 2:
        return False
    try:
        encoded = message_int.to_bytes(em_len, "big")
    except OverflowError:
        return False
    if encoded[-1] != 0xBC:
        return False
    masked_db = encoded[: em_len - _HLEN - 1]
    h = encoded[em_len - _HLEN - 1 : em_len - 1]
    unused_bits = 8 * em_len - em_bits
    if unused_bits and masked_db[0] & (0xFF << (8 - unused_bits)) & 0xFF:
        return False
    db = bytearray(_xor(masked_db, _mgf1(h, em_len - _HLEN - 1)))
    if unused_bits:
        db[0] &= 0xFF >> unused_bits
    ps_len = em_len - _HLEN - salt_length - 2
    if any(db[:ps_len]) or db[ps_len] != 0x01:
        return False
    salt = bytes(db[ps_len + 1 :])
    if len(salt) != salt_length:
        return False
    m_hash = _HASH(message).digest()
    h_prime = _HASH(b"\x00" * 8 + m_hash + salt).digest()
    return hmac.compare_digest(h, h_prime)
