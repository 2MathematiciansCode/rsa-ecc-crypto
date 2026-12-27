"""Tests for ASN.1 DER / PEM key serialization."""

from __future__ import annotations

import base64

import pytest

from crypto_system.ecc import P256, P384, SECP256K1, ECKeyPair, Point
from crypto_system.encoding import (
    _der_integer,
    _der_oid,
    _der_parse_integer,
    _der_parse_oid,
    ec_private_key_from_pem,
    ec_private_key_to_pem,
    ec_public_key_from_pem,
    ec_public_key_to_pem,
    pem_decode,
    pem_encode,
    rsa_private_key_from_pem,
    rsa_private_key_to_pem,
    rsa_public_key_from_pem,
    rsa_public_key_to_pem,
)
from crypto_system.rsa import generate_rsa_keypair


@pytest.fixture(scope="module")
def rsa_keypair():
    return generate_rsa_keypair(1024)


# ---------------------------------------------------------------------------
# PEM helpers
# ---------------------------------------------------------------------------


def test_pem_roundtrip():
    der = bytes(range(100))
    pem = pem_encode("TEST DATA", der)
    assert pem.startswith("-----BEGIN TEST DATA-----\n")
    assert pem.rstrip().endswith("-----END TEST DATA-----")
    label, decoded = pem_decode(pem)
    assert label == "TEST DATA"
    assert decoded == der
    # Lines are wrapped at 64 characters.
    body_lines = pem.strip().splitlines()[1:-1]
    assert all(len(line) <= 64 for line in body_lines)


def test_pem_rejects_invalid_blocks():
    with pytest.raises(ValueError):
        pem_decode("not a pem")
    with pytest.raises(ValueError):
        pem_decode("-----BEGIN A-----\nAAAA\n-----END B-----")
    with pytest.raises(ValueError):
        pem_decode("-----BEGIN A-----\n!!!not-base64!!!\n-----END A-----")


# ---------------------------------------------------------------------------
# DER primitives
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [0, 1, 127, 128, 255, 256, 65535, 65536, 2**512 - 1, 2**1024 + 12345],
)
def test_der_integer_roundtrip(value):
    encoded = _der_integer(value)
    assert encoded[0] == 0x02
    # Skip tag and length bytes to recover content.
    offset = 1
    if encoded[offset] & 0x80:
        offset += 1 + (encoded[offset] & 0x7F)
    else:
        offset += 1
    assert _der_parse_integer(encoded[offset:]) == value
    # Positive integers never have the high bit set in the first content byte.
    assert not (encoded[offset] & 0x80)


@pytest.mark.parametrize(
    "oid",
    ["1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.3.132.0.10", "1.2.840.10045.3.1.7"],
)
def test_der_oid_roundtrip(oid):
    encoded = _der_oid(oid)
    assert encoded[0] == 0x06
    offset = 1
    if encoded[offset] & 0x80:
        offset += 1 + (encoded[offset] & 0x7F)
    else:
        offset += 1
    assert _der_parse_oid(encoded[offset:]) == oid


def test_der_oid_rejects_invalid():
    with pytest.raises(ValueError):
        _der_oid("bad")
    with pytest.raises(ValueError):
        _der_oid("3.1.1")
    with pytest.raises(ValueError):
        _der_oid("1.40.1")


# ---------------------------------------------------------------------------
# RSA PEM
# ---------------------------------------------------------------------------


def test_rsa_pem_roundtrip(rsa_keypair):
    private_key, public_key = rsa_keypair

    public_pem = rsa_public_key_to_pem(public_key)
    assert public_pem.startswith("-----BEGIN PUBLIC KEY-----")
    parsed_public = rsa_public_key_from_pem(public_pem)
    assert parsed_public == public_key

    private_pem = rsa_private_key_to_pem(private_key)
    assert private_pem.startswith("-----BEGIN PRIVATE KEY-----")
    parsed_private = rsa_private_key_from_pem(private_pem)
    assert parsed_private == private_key


def test_rsa_parse_pkcs1_formats(rsa_keypair):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key, public_key = rsa_keypair
    crypto_private = rsa.RSAPrivateNumbers(
        private_key.p,
        private_key.q,
        private_key.d,
        private_key.d % (private_key.p - 1),
        private_key.d % (private_key.q - 1),
        pow(private_key.q, -1, private_key.p),
        rsa.RSAPublicNumbers(public_key.e, public_key.n),
    ).private_key()
    crypto_public = crypto_private.public_key()

    pkcs1_private = crypto_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    assert pkcs1_private.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert rsa_private_key_from_pem(pkcs1_private) == private_key

    pkcs8_private = crypto_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    assert rsa_private_key_from_pem(pkcs8_private) == private_key

    pkcs1_public = crypto_public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.PKCS1
    ).decode()
    assert pkcs1_public.startswith("-----BEGIN RSA PUBLIC KEY-----")
    assert rsa_public_key_from_pem(pkcs1_public) == public_key

    spki_public = crypto_public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    assert rsa_public_key_from_pem(spki_public) == public_key


def test_rsa_parse_rejects_wrong_types(rsa_keypair):
    _, public_key = rsa_keypair
    ec_key = ECKeyPair.generate(P256)
    with pytest.raises(ValueError):
        rsa_public_key_from_pem(ec_public_key_to_pem(ec_key.public_key))
    with pytest.raises(ValueError):
        rsa_private_key_from_pem(ec_private_key_to_pem(ec_key))
    with pytest.raises(ValueError):
        rsa_public_key_from_pem("garbage")
    with pytest.raises(ValueError):
        rsa_public_key_from_pem(pem_encode("PUBLIC KEY", b"\x30\x00"))
    assert public_key.n > 0  # fixture used


# ---------------------------------------------------------------------------
# EC PEM
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("curve", [P256, P384, SECP256K1], ids=lambda c: c.name)
def test_ec_pem_roundtrip(curve):
    keypair = ECKeyPair.generate(curve)

    public_pem = ec_public_key_to_pem(keypair.public_key)
    assert public_pem.startswith("-----BEGIN PUBLIC KEY-----")
    assert ec_public_key_from_pem(public_pem) == keypair.public_key

    private_pem = ec_private_key_to_pem(keypair)
    assert private_pem.startswith("-----BEGIN EC PRIVATE KEY-----")
    parsed = ec_private_key_from_pem(private_pem)
    assert parsed == keypair


def test_ec_parse_pkcs8_private():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    keypair = ECKeyPair.generate(P256)
    crypto_public = ec.EllipticCurvePublicNumbers(
        keypair.public_key.x, keypair.public_key.y, ec.SECP256R1()
    ).public_key()
    crypto_private = ec.EllipticCurvePrivateNumbers(
        keypair.private_key, crypto_public.public_numbers()
    ).private_key()
    pkcs8 = crypto_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    assert pkcs8.startswith("-----BEGIN PRIVATE KEY-----")
    assert ec_private_key_from_pem(pkcs8) == keypair


def test_ec_parse_rejects_bad_input():
    with pytest.raises(ValueError):
        ec_public_key_from_pem("garbage")
    with pytest.raises(ValueError):
        ec_private_key_from_pem("garbage")
    with pytest.raises(ValueError):
        ec_private_key_from_pem(pem_encode("EC PRIVATE KEY", b"\x30\x00"))
    with pytest.raises(ValueError):
        ec_public_key_from_pem(pem_encode("PUBLIC KEY", b"\x30\x00"))
    with pytest.raises(ValueError):
        # A valid SPKI structure but an unsupported curve OID.
        from crypto_system.encoding import (
            OID_EC_PUBLIC_KEY,
            _der_bit_string,
            _der_oid,
            _der_sequence,
        )

        spki = _der_sequence(
            _der_sequence(_der_oid(OID_EC_PUBLIC_KEY), _der_oid("1.3.132.0.99")),
            _der_bit_string(b"\x04" + b"\x00" * 64),
        )
        ec_public_key_from_pem(pem_encode("PUBLIC KEY", spki))


def test_ec_parse_rejects_invalid_point():
    from crypto_system.encoding import OID_EC_PUBLIC_KEY, _der_bit_string, _der_oid, _der_sequence

    spki = _der_sequence(
        _der_sequence(_der_oid(OID_EC_PUBLIC_KEY), _der_oid(P256.oid)),
        _der_bit_string(b"\x04" + b"\x00" * 64),
    )
    with pytest.raises(ValueError):
        ec_public_key_from_pem(pem_encode("PUBLIC KEY", spki))


def test_ec_public_key_infinity_rejected():
    with pytest.raises(ValueError):
        ec_public_key_to_pem(Point(P256, None, None))


def test_pem_der_content_is_valid_base64():
    keypair = ECKeyPair.generate(P256)
    label, der = pem_decode(ec_private_key_to_pem(keypair))
    assert label == "EC PRIVATE KEY"
    assert base64.b64encode(der).decode()  # non-empty and decodable
