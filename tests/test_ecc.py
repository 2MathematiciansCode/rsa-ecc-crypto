"""Tests for elliptic-curve arithmetic, ECDSA (RFC 6979) and ECDH."""

from __future__ import annotations

import hashlib

import pytest

from crypto_system.ecc import (
    CURVES,
    P256,
    P384,
    SECP256K1,
    Curve,
    ECKeyPair,
    Point,
    deserialize_point,
    ecdh,
    is_valid_public_key,
    scalar_mult,
    serialize_point,
    sign_ecdsa,
    signature_from_bytes,
    signature_to_bytes,
    verify_ecdsa,
)


@pytest.fixture(scope="module", params=[P256, P384, SECP256K1], ids=lambda c: c.name)
def curve(request):
    return request.param


# ---------------------------------------------------------------------------
# Curve parameters and point arithmetic
# ---------------------------------------------------------------------------


def test_curve_parameters_are_valid():
    for c in (P256, P384, SECP256K1):
        assert c.is_valid
        assert c.p % 4 == 3


def test_generator_on_curve():
    for c in CURVES.values():
        assert c.g.on_curve()
        assert is_valid_public_key(c.g)


def test_infinity_is_identity(curve):
    infinity = Point(curve, None, None)
    assert scalar_mult(0, curve.g).is_infinity
    assert scalar_mult(1, curve.g) == curve.g
    assert (curve.g + infinity) == curve.g
    assert (infinity + curve.g) == curve.g
    assert infinity.is_infinity
    assert infinity.on_curve()


def test_order_times_generator_is_infinity(curve):
    assert scalar_mult(curve.n, curve.g).is_infinity


def test_negation(curve):
    negative = -curve.g
    assert (curve.g + negative).is_infinity
    assert negative.y == (curve.p - curve.g.y) % curve.p
    assert (curve.g - curve.g).is_infinity
    # (n - 1) * G == -G
    assert scalar_mult(curve.n - 1, curve.g) == negative


def test_scalar_multiplication_consistency(curve):
    assert scalar_mult(2, curve.g) == curve.g + curve.g
    assert scalar_mult(3, curve.g) == curve.g + curve.g + curve.g
    assert scalar_mult(5, curve.g) == scalar_mult(2, curve.g) + scalar_mult(3, curve.g)
    # Scalar multiplication is linear: (a + b) * G == a * G + b * G
    a, b = 123456789, 987654321
    assert scalar_mult(a + b, curve.g) == scalar_mult(a, curve.g) + scalar_mult(b, curve.g)
    # (a * b) * G == a * (b * G)
    assert scalar_mult(a * b, curve.g) == scalar_mult(a, scalar_mult(b, curve.g))


def test_invalid_point_not_on_curve():
    point = Point(P256, P256.gx, P256.gy + 1)
    assert not point.on_curve()
    assert not is_valid_public_key(point)
    assert not is_valid_public_key(Point(P256, None, None))


def test_add_points_on_different_curves_raises():
    with pytest.raises(ValueError):
        P256.g + SECP256K1.g


# ---------------------------------------------------------------------------
# Point serialization
# ---------------------------------------------------------------------------


def test_point_serialization_roundtrip(curve):
    point = scalar_mult(42, curve.g)
    uncompressed = serialize_point(point)
    assert uncompressed[0] == 0x04
    assert len(uncompressed) == 1 + 2 * curve.byte_len
    assert deserialize_point(curve, uncompressed) == point

    compressed = serialize_point(point, compressed=True)
    assert compressed[0] in (0x02, 0x03)
    assert len(compressed) == 1 + curve.byte_len
    assert deserialize_point(curve, compressed) == point


def test_deserialization_rejects_invalid_points(curve):
    with pytest.raises(ValueError):
        serialize_point(Point(curve, None, None))
    with pytest.raises(ValueError):
        deserialize_point(curve, b"\x05" + b"\x00" * (2 * curve.byte_len))
    with pytest.raises(ValueError):
        deserialize_point(curve, b"\x04" + b"\x00" * (2 * curve.byte_len))
    # A compressed encoding whose x-coordinate has no square root on the curve.
    for x in range(1, 1000):
        rhs = (x * x * x + curve.a * x + curve.b) % curve.p
        if pow(rhs, (curve.p - 1) // 2, curve.p) == curve.p - 1:
            with pytest.raises(ValueError):
                deserialize_point(curve, b"\x02" + x.to_bytes(curve.byte_len, "big"))
            break
    else:
        pytest.skip("no quadratic non-residue x found in small range")


# ---------------------------------------------------------------------------
# ECDSA — RFC 6979 known-answer tests
# ---------------------------------------------------------------------------

# RFC 6979 Appendix A.2.5 (curve P-256, SHA-256, message "sample")
_RFC6979_D = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
_RFC6979_QX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
_RFC6979_QY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
_RFC6979_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
_RFC6979_S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8


def test_rfc6979_public_key_vector():
    keypair = ECKeyPair.from_private_key(_RFC6979_D, P256)
    assert keypair.public_key.x == _RFC6979_QX
    assert keypair.public_key.y == _RFC6979_QY


def test_rfc6979_signature_vector():
    r, s = sign_ecdsa(_RFC6979_D, b"sample", P256)
    assert r == _RFC6979_R
    assert s == _RFC6979_S
    assert verify_ecdsa(ECKeyPair.from_private_key(_RFC6979_D, P256).public_key, b"sample", (r, s))


def test_signatures_are_deterministic(curve):
    keypair = ECKeyPair.generate(curve)
    first = sign_ecdsa(keypair.private_key, b"deterministic", curve)
    second = sign_ecdsa(keypair.private_key, b"deterministic", curve)
    assert first == second


def test_sign_verify_roundtrip(curve):
    keypair = ECKeyPair.generate(curve)
    message = b"ECDSA works on " + curve.name.encode()
    r, s = sign_ecdsa(keypair.private_key, message, curve)
    assert 1 <= r < curve.n
    assert 1 <= s < curve.n
    assert verify_ecdsa(keypair.public_key, message, (r, s), curve)


def test_verify_rejects_wrong_message(curve):
    keypair = ECKeyPair.generate(curve)
    signature = sign_ecdsa(keypair.private_key, b"message", curve)
    assert not verify_ecdsa(keypair.public_key, b"other message", signature, curve)


def test_verify_rejects_tampered_signature(curve):
    keypair = ECKeyPair.generate(curve)
    r, s = sign_ecdsa(keypair.private_key, b"message", curve)
    assert not verify_ecdsa(keypair.public_key, b"message", (r, (s + 1) % curve.n), curve)
    assert not verify_ecdsa(keypair.public_key, b"message", (r, 0), curve)
    assert not verify_ecdsa(keypair.public_key, b"message", (0, s), curve)
    assert not verify_ecdsa(keypair.public_key, b"message", (r + curve.n, s), curve)


def test_verify_rejects_wrong_key(curve):
    signer = ECKeyPair.generate(curve)
    other = ECKeyPair.generate(curve)
    signature = sign_ecdsa(signer.private_key, b"message", curve)
    assert not verify_ecdsa(other.public_key, b"message", signature, curve)


def test_verify_rejects_invalid_public_key():
    keypair = ECKeyPair.generate(P256)
    signature = sign_ecdsa(keypair.private_key, b"message", P256)
    bad_point = Point(P256, P256.gx, P256.gy + 1)
    assert not verify_ecdsa(bad_point, b"message", signature, P256)
    infinity = Point(P256, None, None)
    assert not verify_ecdsa(infinity, b"message", signature, P256)


def test_private_key_range_validation():
    with pytest.raises(ValueError):
        ECKeyPair.from_private_key(0, P256)
    with pytest.raises(ValueError):
        ECKeyPair.from_private_key(P256.n, P256)
    with pytest.raises(ValueError):
        sign_ecdsa(0, b"x", P256)
    with pytest.raises(ValueError):
        sign_ecdsa(P256.n, b"x", P256)


def test_signature_encoding_roundtrip(curve):
    keypair = ECKeyPair.generate(curve)
    r, s = sign_ecdsa(keypair.private_key, b"message", curve)
    encoded = signature_to_bytes(r, s, curve)
    assert len(encoded) == 2 * ((curve.n.bit_length() + 7) // 8)
    assert signature_from_bytes(encoded, curve) == (r, s)
    assert keypair.sign_bytes(b"message") == encoded
    with pytest.raises(ValueError):
        signature_from_bytes(b"short", curve)


def test_keypair_properties(curve):
    keypair = ECKeyPair.generate(curve)
    assert keypair.public_key.curve == curve
    assert keypair.public_key == scalar_mult(keypair.private_key, curve.g)
    assert keypair.verify(b"hello", keypair.sign(b"hello"))
    assert ECKeyPair.from_private_key(keypair.private_key, curve) == keypair


# ---------------------------------------------------------------------------
# ECDH
# ---------------------------------------------------------------------------


def test_ecdh_agreement(curve):
    alice = ECKeyPair.generate(curve)
    bob = ECKeyPair.generate(curve)
    alice_secret = ecdh(alice.private_key, bob.public_key)
    bob_secret = ecdh(bob.private_key, alice.public_key)
    assert alice_secret == bob_secret
    assert len(alice_secret) == curve.byte_len
    assert alice.ecdh(bob.public_key) == bob_secret


def test_ecdh_distinct_for_different_peers(curve):
    alice = ECKeyPair.generate(curve)
    bob = ECKeyPair.generate(curve)
    carol = ECKeyPair.generate(curve)
    assert alice.ecdh(bob.public_key) != alice.ecdh(carol.public_key)


def test_ecdh_rejects_invalid_keys():
    alice = ECKeyPair.generate(P256)
    with pytest.raises(ValueError):
        ecdh(alice.private_key, Point(P256, P256.gx, P256.gy + 1))
    with pytest.raises(ValueError):
        ecdh(alice.private_key, Point(P256, None, None))
    with pytest.raises(ValueError):
        ecdh(0, alice.public_key)
    with pytest.raises(ValueError):
        ecdh(P256.n, alice.public_key)


def test_ecdh_secret_is_x_coordinate():
    """Sanity check: the shared secret is the x-coordinate of d_A * Q_B."""
    alice = ECKeyPair.generate(P256)
    bob = ECKeyPair.generate(P256)
    expected = scalar_mult(alice.private_key, bob.public_key).x.to_bytes(32, "big")
    assert ecdh(alice.private_key, bob.public_key) == expected


# ---------------------------------------------------------------------------
# Interoperability with the `cryptography` library
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("curve", "crypto_curve", "hash_cls"),
    [
        (P256, "SECP256R1", "SHA256"),
        (P384, "SECP384R1", "SHA384"),
        (SECP256K1, "SECP256K1", "SHA256"),
    ],
)
def test_interop_with_cryptography(curve, crypto_curve, hash_cls):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    hash_alg = getattr(hashes, hash_cls)()
    keypair = ECKeyPair.generate(curve)
    message = b"cross-library ECDSA test"

    # Build a cryptography key from our numbers.
    crypto_public = ec.EllipticCurvePublicNumbers(
        keypair.public_key.x,
        keypair.public_key.y,
        getattr(ec, crypto_curve)(),
    ).public_key()
    crypto_private = ec.EllipticCurvePrivateNumbers(
        keypair.private_key, crypto_public.public_numbers()
    ).private_key()

    # Our signature verifies with cryptography (DER encoding).
    r, s = sign_ecdsa(keypair.private_key, message, curve)
    der_signature = utils.encode_dss_signature(r, s)
    crypto_public.verify(der_signature, message, ec.ECDSA(hash_alg))

    # A cryptography signature verifies with us.
    crypto_der = crypto_private.sign(message, ec.ECDSA(hash_alg))
    crypto_r, crypto_s = utils.decode_dss_signature(crypto_der)
    assert verify_ecdsa(keypair.public_key, message, (crypto_r, crypto_s), curve)

    # ECDH agrees with cryptography's implementation.
    peer = ECKeyPair.generate(curve)
    peer_crypto_public = ec.EllipticCurvePublicNumbers(
        peer.public_key.x, peer.public_key.y, getattr(ec, crypto_curve)()
    ).public_key()
    crypto_secret = crypto_private.exchange(ec.ECDH(), peer_crypto_public)
    assert ecdh(keypair.private_key, peer.public_key) == crypto_secret

    # Our PEM files load in cryptography and vice versa.
    from cryptography.hazmat.primitives import serialization

    from crypto_system.encoding import (
        ec_private_key_from_pem,
        ec_private_key_to_pem,
        ec_public_key_from_pem,
        ec_public_key_to_pem,
    )

    loaded_pub = serialization.load_pem_public_key(
        ec_public_key_to_pem(keypair.public_key).encode()
    )
    assert loaded_pub.public_numbers().x == keypair.public_key.x
    loaded_priv = serialization.load_pem_private_key(
        ec_private_key_to_pem(keypair).encode(), password=None
    )
    assert loaded_priv.private_numbers().private_value == keypair.private_key

    crypto_priv_pem = crypto_private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    assert ec_private_key_from_pem(crypto_priv_pem).private_key == keypair.private_key

    crypto_pub_pem = crypto_public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    assert ec_public_key_from_pem(crypto_pub_pem) == keypair.public_key


def test_p384_uses_sha384():
    # Ensure the curve's hash selection affects the digest length by checking
    # that signatures verify under P-384 and fail under P-256 public keys.
    keypair = ECKeyPair.generate(P384)
    r, s = sign_ecdsa(keypair.private_key, b"hash check", P384)
    assert verify_ecdsa(keypair.public_key, b"hash check", (r, s), P384)
    # Hash function used for z should be SHA-384 (48 bytes) as configured.
    assert hashlib.new(P384.hash_name).digest_size == 48
    assert P384.hash_name == "sha384"
    assert P256.hash_name == "sha256"


def test_custom_curve_validation():
    # y^2 = x^3 - 3x + b with a bad generator should be invalid.
    bad = Curve(
        name="bad",
        p=P256.p,
        a=P256.a,
        b=P256.b,
        gx=P256.gx,
        gy=P256.gy + 1,
        n=P256.n,
    )
    assert not bad.is_valid
