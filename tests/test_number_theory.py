"""Tests for the number-theory module backing RSA and ECC."""

from __future__ import annotations

import secrets

import pytest

from crypto_system.number_theory import (
    carmichael_lambda,
    chinese_remainder,
    euler_totient,
    extended_gcd,
    factorize,
    gcd,
    legendre_symbol,
    mod_inverse,
    mod_sqrt,
)


def test_extended_gcd_known_values():
    g, x, y = extended_gcd(240, 46)
    assert g == 2
    assert 240 * x + 46 * y == 2

    g, x, y = extended_gcd(17, 3120)
    assert g == 1
    assert 17 * x + 3120 * y == 1

    g, x, y = extended_gcd(0, 5)
    assert (g, x, y) == (5, 0, 1)

    g, x, y = extended_gcd(-12, 8)
    assert g == 4
    assert -12 * x + 8 * y == 4


def test_gcd():
    assert gcd(240, 46) == 2
    assert gcd(17, 3120) == 1
    assert gcd(0, 0) == 0
    assert gcd(54, 24) == 6


def test_mod_inverse():
    assert mod_inverse(17, 3120) == 2753
    assert mod_inverse(3, 11) == 4
    assert mod_inverse(7, 13) == 2
    assert mod_inverse(-3, 11) == 7  # -3 = 8 (mod 11), and 8 * 7 = 56 = 1 (mod 11)
    with pytest.raises(ValueError):
        mod_inverse(4, 8)
    with pytest.raises(ValueError):
        mod_inverse(5, 0)
    with pytest.raises(ValueError):
        mod_inverse(5, -7)


def test_mod_inverse_random_coprimes():
    for _ in range(100):
        modulus = secrets.randbelow(10**9 - 2) + 2
        while True:
            value = secrets.randbelow(modulus - 1) + 1
            if gcd(value, modulus) == 1:
                break
        inverse = mod_inverse(value, modulus)
        assert (value * inverse) % modulus == 1


def test_chinese_remainder():
    assert chinese_remainder([(2, 3), (3, 5), (2, 7)]) == (23, 105)
    # RSA CRT: 65 mod 61 = 4, 65 mod 53 = 12.
    assert chinese_remainder([(4, 61), (12, 53)]) == (65, 3233)
    assert chinese_remainder([(5, 11)]) == (5, 11)
    with pytest.raises(ValueError):
        chinese_remainder([])
    with pytest.raises(ValueError):
        chinese_remainder([(1, 4), (2, 6)])  # moduli are not coprime
    with pytest.raises(ValueError):
        chinese_remainder([(1, 0)])


def test_chinese_remainder_random_system():
    moduli = [11, 13, 17, 19]
    product = 11 * 13 * 17 * 19
    secret = secrets.randbelow(product)
    congruences = [(secret % m, m) for m in moduli]
    value, modulus = chinese_remainder(congruences)
    assert modulus == product
    assert value == secret


def test_factorize():
    assert factorize(1) == {}
    assert factorize(360) == {2: 3, 3: 2, 5: 1}
    assert factorize(3233) == {53: 1, 61: 1}
    assert factorize(97) == {97: 1}
    with pytest.raises(ValueError):
        factorize(0)


def test_euler_totient():
    assert euler_totient(1) == 1
    assert euler_totient(9) == 6
    assert euler_totient(61 * 53) == 3120
    assert euler_totient(97) == 96
    with pytest.raises(ValueError):
        euler_totient(0)


def test_carmichael_lambda():
    assert carmichael_lambda(1) == 1
    assert carmichael_lambda(8) == 2
    assert carmichael_lambda(15) == 4
    # 561 = 3 * 11 * 17 is a Carmichael number: λ = lcm(2, 10, 16) = 80.
    assert carmichael_lambda(561) == 80
    with pytest.raises(ValueError):
        carmichael_lambda(0)


def test_legendre_symbol():
    assert legendre_symbol(2, 7) == 1
    assert legendre_symbol(3, 7) == -1
    assert legendre_symbol(7, 7) == 0
    assert legendre_symbol(4, 13) == 1
    assert legendre_symbol(10, 13) == 1
    assert legendre_symbol(2, 13) == -1
    with pytest.raises(ValueError):
        legendre_symbol(2, 2)
    with pytest.raises(ValueError):
        legendre_symbol(2, 8)


@pytest.mark.parametrize("p", [11, 13, 17, 41, 97, 103, 1009])
def test_mod_sqrt(p):
    for x in range(1, min(p, 100)):
        square = (x * x) % p
        root = mod_sqrt(square, p)
        assert root is not None
        assert (root * root) % p == square
        if square != 0:
            assert root != 0


@pytest.mark.parametrize("p", [11, 13, 17, 41, 97])
def test_mod_sqrt_non_residue_and_zero(p):
    assert mod_sqrt(0, p) == 0
    non_residue = next(a for a in range(1, p) if legendre_symbol(a, p) == -1)
    assert mod_sqrt(non_residue, p) is None


def test_mod_sqrt_rejects_bad_modulus():
    with pytest.raises(ValueError):
        mod_sqrt(4, 1)
    with pytest.raises(ValueError):
        mod_sqrt(4, 2)
    with pytest.raises(ValueError):
        mod_sqrt(4, 16)
