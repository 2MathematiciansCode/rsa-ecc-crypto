"""Tests for the pure-Python RSA implementation (OAEP + PSS)."""

from __future__ import annotations

import pytest

from crypto_system.rsa import (
    generate_prime,
    generate_rsa_keypair,
    is_probable_prime,
    rsa_oaep_decrypt,
    rsa_oaep_encrypt,
    rsa_pss_sign,
    rsa_pss_verify,
)


@pytest.fixture(scope="session")
def keypair_1024():
    return generate_rsa_keypair(1024)


@pytest.fixture(scope="session")
def keypair_2048():
    return generate_rsa_keypair(2048)


# ---------------------------------------------------------------------------
# Primality
# ---------------------------------------------------------------------------


def test_small_primes():
    for p in (2, 3, 5, 7, 11, 97, 65537):
        assert is_probable_prime(p)
    for n in (0, 1, 4, 6, 9, 15, 21, 100, 561, 1105, 1729):
        assert not is_probable_prime(n)


def test_generate_prime_bit_length():
    for bits in (16, 64, 128):
        p = generate_prime(bits)
        assert p.bit_length() == bits
        assert is_probable_prime(p)


def test_generate_prime_rejects_small():
    with pytest.raises(ValueError):
        generate_prime(8)


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------


def test_keypair_relations(keypair_1024):
    private_key, public_key = keypair_1024
    assert public_key.n == private_key.n
    assert public_key.e == 65537
    assert private_key.n == private_key.p * private_key.q
    assert is_probable_prime(private_key.p)
    assert is_probable_prime(private_key.q)
    assert (private_key.e * private_key.d) % ((private_key.p - 1) * (private_key.q - 1)) == 1
    assert public_key.key_size_bits == 1024


def test_keypair_2048_size(keypair_2048):
    private_key, public_key = keypair_2048
    assert public_key.key_size_bits == 2048
    assert public_key.key_size_bytes == 256
    assert private_key.public_key == public_key


def test_keygen_rejects_bad_sizes():
    with pytest.raises(ValueError):
        generate_rsa_keypair(512)
    with pytest.raises(ValueError):
        generate_rsa_keypair(1025)
    with pytest.raises(ValueError):
        generate_rsa_keypair(1024, e=2)


def test_private_op_with_blinding_matches_unblinded(keypair_1024):
    private_key, _ = keypair_1024
    for value in (0, 1, 2, 12345, private_key.n - 1):
        assert private_key._private_op(value) == pow(value, private_key.d, private_key.n)


def test_private_op_rejects_out_of_range(keypair_1024):
    private_key, _ = keypair_1024
    with pytest.raises(ValueError):
        private_key._private_op(-1)
    with pytest.raises(ValueError):
        private_key._private_op(private_key.n)


# ---------------------------------------------------------------------------
# OAEP
# ---------------------------------------------------------------------------


def test_oaep_roundtrip(keypair_1024):
    private_key, public_key = keypair_1024
    for message in (b"", b"hello world", b"\x00\x01\x02" * 10, b"a" * 62):
        assert rsa_oaep_decrypt(private_key, rsa_oaep_encrypt(public_key, message)) == message


def test_oaep_randomized(keypair_1024):
    _, public_key = keypair_1024
    assert rsa_oaep_encrypt(public_key, b"same") != rsa_oaep_encrypt(public_key, b"same")


def test_oaep_label(keypair_1024):
    private_key, public_key = keypair_1024
    ciphertext = rsa_oaep_encrypt(public_key, b"secret", label=b"context")
    assert rsa_oaep_decrypt(private_key, ciphertext, label=b"context") == b"secret"
    with pytest.raises(ValueError):
        rsa_oaep_decrypt(private_key, ciphertext, label=b"wrong")


def test_oaep_message_too_long(keypair_1024):
    _, public_key = keypair_1024
    with pytest.raises(ValueError, match="too long"):
        rsa_oaep_encrypt(public_key, b"x" * 63)


def test_oaep_max_message_length_2048(keypair_2048):
    private_key, public_key = keypair_2048
    message = b"x" * 190  # 256 - 2*32 - 2
    assert rsa_oaep_decrypt(private_key, rsa_oaep_encrypt(public_key, message)) == message
    with pytest.raises(ValueError):
        rsa_oaep_encrypt(public_key, b"x" * 191)


def test_oaep_tampered_ciphertext(keypair_1024):
    private_key, public_key = keypair_1024
    ciphertext = bytearray(rsa_oaep_encrypt(public_key, b"secret"))
    ciphertext[0] ^= 0x01
    with pytest.raises(ValueError):
        rsa_oaep_decrypt(private_key, bytes(ciphertext))


def test_oaep_wrong_key(keypair_1024):
    _, public_key = keypair_1024
    other_private, _ = generate_rsa_keypair(1024)
    ciphertext = rsa_oaep_encrypt(public_key, b"secret")
    with pytest.raises(ValueError):
        rsa_oaep_decrypt(other_private, ciphertext)


def test_oaep_bad_lengths(keypair_1024):
    private_key, _ = keypair_1024
    with pytest.raises(ValueError):
        rsa_oaep_decrypt(private_key, b"short")
    with pytest.raises(ValueError):
        rsa_oaep_decrypt(private_key, b"\xff" * 128)


# ---------------------------------------------------------------------------
# PSS
# ---------------------------------------------------------------------------


def test_pss_roundtrip(keypair_1024):
    private_key, public_key = keypair_1024
    signature = rsa_pss_sign(private_key, b"message")
    assert len(signature) == 128
    assert rsa_pss_verify(public_key, b"message", signature)


def test_pss_randomized_and_verifiable(keypair_1024):
    private_key, public_key = keypair_1024
    first = rsa_pss_sign(private_key, b"message")
    second = rsa_pss_sign(private_key, b"message")
    assert first != second
    assert rsa_pss_verify(public_key, b"message", first)
    assert rsa_pss_verify(public_key, b"message", second)


def test_pss_tampered_message(keypair_1024):
    private_key, public_key = keypair_1024
    signature = rsa_pss_sign(private_key, b"message")
    assert not rsa_pss_verify(public_key, b"messagf", signature)


def test_pss_tampered_signature(keypair_1024):
    private_key, public_key = keypair_1024
    signature = bytearray(rsa_pss_sign(private_key, b"message"))
    signature[-2] ^= 0xFF
    assert not rsa_pss_verify(public_key, b"message", bytes(signature))


def test_pss_wrong_key(keypair_1024):
    private_key, _ = keypair_1024
    _, other_public = generate_rsa_keypair(1024)
    signature = rsa_pss_sign(private_key, b"message")
    assert not rsa_pss_verify(other_public, b"message", signature)


def test_pss_invalid_lengths(keypair_1024):
    private_key, public_key = keypair_1024
    assert not rsa_pss_verify(public_key, b"message", b"short")
    assert not rsa_pss_verify(public_key, b"message", b"\xff" * 128)
    assert not rsa_pss_verify(public_key, b"message", b"\x00" * 128)
    # Signature representative >= n must be rejected.
    assert not rsa_pss_verify(public_key, b"message", public_key.n.to_bytes(128, "big"))


def test_pss_custom_salt_length(keypair_1024):
    private_key, public_key = keypair_1024
    signature = rsa_pss_sign(private_key, b"message", salt_length=16)
    assert rsa_pss_verify(public_key, b"message", signature, salt_length=16)
    assert not rsa_pss_verify(public_key, b"message", signature, salt_length=32)


# ---------------------------------------------------------------------------
# Interoperability with the `cryptography` library
# ---------------------------------------------------------------------------


def test_interop_with_cryptography(keypair_2048):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    private_key, public_key = keypair_2048
    crypto_public = rsa.RSAPublicNumbers(public_key.e, public_key.n).public_key()
    crypto_private = rsa.RSAPrivateNumbers(
        private_key.p,
        private_key.q,
        private_key.d,
        private_key.d % (private_key.p - 1),
        private_key.d % (private_key.q - 1),
        pow(private_key.q, -1, private_key.p),
        rsa.RSAPublicNumbers(public_key.e, public_key.n),
    ).private_key()

    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)

    # Our OAEP ciphertext decrypts with cryptography.
    message = b"cross-library OAEP test"
    our_ciphertext = rsa_oaep_encrypt(public_key, message)
    assert crypto_private.decrypt(our_ciphertext, oaep) == message

    # cryptography OAEP ciphertext decrypts with our implementation.
    crypto_ciphertext = crypto_public.encrypt(message, oaep)
    assert rsa_oaep_decrypt(private_key, crypto_ciphertext) == message

    # Our PSS signature verifies with cryptography.
    our_signature = rsa_pss_sign(private_key, message)
    crypto_public.verify(our_signature, message, pss, hashes.SHA256())

    # cryptography PSS signature verifies with us.
    crypto_signature = crypto_private.sign(message, pss, hashes.SHA256())
    assert rsa_pss_verify(public_key, message, crypto_signature)
    assert len(crypto_signature) == 256

    # PEM serialization round-trips through cryptography's loader.
    from crypto_system.encoding import rsa_private_key_to_pem, rsa_public_key_to_pem

    loaded_public = serialization.load_pem_public_key(rsa_public_key_to_pem(public_key).encode())
    assert loaded_public.public_numbers().n == public_key.n
    loaded_private = serialization.load_pem_private_key(
        rsa_private_key_to_pem(private_key).encode(), password=None
    )
    assert loaded_private.private_numbers().d == private_key.d
