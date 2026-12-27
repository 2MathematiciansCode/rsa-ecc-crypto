"""Elementary number theory used by RSA and elliptic-curve cryptography.

Pure-Python implementations of the underlying algorithms:

- Extended Euclidean algorithm (:func:`extended_gcd`) and modular inverse
  (:func:`mod_inverse`)
- Chinese Remainder Theorem (:func:`chinese_remainder`)
- Legendre symbol (:func:`legendre_symbol`) and modular square root via
  Tonelli-Shanks (:func:`mod_sqrt`)
- Prime factorisation by trial division, Euler's totient, and Carmichael's
  lambda (:func:`factorize`, :func:`euler_totient`, :func:`carmichael_lambda`)
- Deterministic primality testing for small integers is in :mod:`rsa`
  (Miller-Rabin), while RSA key generation uses :func:`generate_prime` there.
"""

from __future__ import annotations


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Return ``(g, x, y)`` with ``g = gcd(a, b)`` and ``a*x + b*y == g``."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y
    if old_r < 0:
        old_r, old_x, old_y = -old_r, -old_x, -old_y
    return old_r, old_x, old_y


def gcd(a: int, b: int) -> int:
    """Greatest common divisor of two integers."""
    return extended_gcd(a, b)[0]


def mod_inverse(a: int, modulus: int) -> int:
    """Return ``a**-1 mod modulus``.

    Raises ``ValueError`` if ``modulus <= 0`` or ``a`` is not invertible.
    """
    if modulus <= 0:
        raise ValueError("Modulus must be positive")
    g, x, _ = extended_gcd(a, modulus)
    if g != 1:
        raise ValueError(f"{a} has no modular inverse modulo {modulus}")
    return x % modulus


def chinese_remainder(congruences: list[tuple[int, int]]) -> tuple[int, int]:
    """Solve a system of congruences with pairwise coprime moduli.

    Each item is ``(residue, modulus)`` representing ``x = residue (mod modulus)``.
    Returns ``(x, M)`` with ``0 <= x < M`` and ``M`` the product of the moduli.

    Raises ``ValueError`` if the list is empty, a modulus is not positive, the
    moduli are not pairwise coprime, or the system is inconsistent.
    """
    if not congruences:
        raise ValueError("At least one congruence is required")
    x = 0
    combined_modulus = 1
    for residue, modulus in congruences:
        if modulus <= 0:
            raise ValueError("Moduli must be positive")
        if gcd(combined_modulus, modulus) != 1:
            raise ValueError("Moduli must be pairwise coprime")
        # x + combined_modulus * t = residue (mod modulus)
        t = ((residue - x) * mod_inverse(combined_modulus % modulus, modulus)) % modulus
        x += combined_modulus * t
        combined_modulus *= modulus
    return x % combined_modulus, combined_modulus


def factorize(n: int) -> dict[int, int]:
    """Return the prime factorisation of ``n`` as ``{prime: exponent}``.

    Uses trial division — intended for the small numbers used in worked
    examples, not for factoring large RSA moduli.
    """
    if n < 1:
        raise ValueError("n must be a positive integer")
    factors: dict[int, int] = {}
    remaining = n
    divisor = 2
    while divisor * divisor <= remaining:
        while remaining % divisor == 0:
            factors[divisor] = factors.get(divisor, 0) + 1
            remaining //= divisor
        divisor = 3 if divisor == 2 else divisor + 2
    if remaining > 1:
        factors[remaining] = factors.get(remaining, 0) + 1
    return factors


def euler_totient(n: int) -> int:
    """Return Euler's totient ``φ(n)`` = count of integers in [1, n] coprime to n."""
    if n < 1:
        raise ValueError("n must be a positive integer")
    result = n
    remaining = n
    divisor = 2
    while divisor * divisor <= remaining:
        if remaining % divisor == 0:
            while remaining % divisor == 0:
                remaining //= divisor
            result -= result // divisor
        divisor = 3 if divisor == 2 else divisor + 2
    if remaining > 1:
        result -= result // remaining
    return result


def carmichael_lambda(n: int) -> int:
    """Return Carmichael's function ``λ(n)`` for n >= 1."""
    if n < 1:
        raise ValueError("n must be a positive integer")
    if n == 1:
        return 1
    from math import lcm

    result = 1
    for prime, exponent in factorize(n).items():
        if prime == 2 and exponent >= 3:
            component = 2 ** (exponent - 2)
        else:
            component = (prime - 1) * prime ** (exponent - 1)
        result = lcm(result, component)
    return result


def legendre_symbol(a: int, p: int) -> int:
    """Return the Legendre symbol ``(a/p)`` ∈ {-1, 0, 1} for an odd prime p."""
    if p <= 2 or p % 2 == 0:
        raise ValueError("p must be an odd prime")
    value = pow(a % p, (p - 1) // 2, p)
    return -1 if value == p - 1 else value


def mod_sqrt(a: int, p: int) -> int | None:
    """Return a square root of ``a`` modulo an odd prime ``p``, or None.

    Uses the simple exponentiation shortcut when ``p % 4 == 3`` and the
    Tonelli-Shanks algorithm otherwise. The returned root ``r`` satisfies
    ``r*r = a (mod p)``; the other root is ``p - r``.
    """
    if p <= 2 or p % 2 == 0:
        raise ValueError("Modulus must be an odd prime")
    a %= p
    if a == 0:
        return 0
    if legendre_symbol(a, p) != 1:
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)

    # Tonelli-Shanks: write p - 1 = q * 2^s with q odd.
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while legendre_symbol(z, p) != -1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(a, q, p)
    r = pow(a, (q + 1) // 2, p)
    while t != 1:
        i = 1
        t2 = (t * t) % p
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
            if i == m:
                return None  # pragma: no cover - unreachable for a residue
        b = pow(c, 1 << (m - i - 1), p)
        r = (r * b) % p
        c = (b * b) % p
        t = (t * c) % p
        m = i
    return r
