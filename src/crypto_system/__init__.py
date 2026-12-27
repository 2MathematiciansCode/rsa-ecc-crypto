"""RSA + ECC cryptography toolkit — pure Python, zero runtime dependencies.

Public API
----------

RSA (RFC 8017):
    :class:`RSAPublicKey`, :class:`RSAPrivateKey`, :func:`generate_rsa_keypair`,
    :func:`rsa_oaep_encrypt`, :func:`rsa_oaep_decrypt`,
    :func:`rsa_pss_sign`, :func:`rsa_pss_verify`

Elliptic curves:
    :class:`Curve`, :class:`Point`, :data:`P256`, :data:`P384`, :data:`SECP256K1`,
    :class:`ECKeyPair`, :func:`sign_ecdsa`, :func:`verify_ecdsa`, :func:`ecdh`

PEM encoding:
    :func:`rsa_public_key_to_pem`, :func:`rsa_private_key_to_pem`,
    :func:`rsa_public_key_from_pem`, :func:`rsa_private_key_from_pem`,
    :func:`ec_public_key_to_pem`, :func:`ec_private_key_to_pem`,
    :func:`ec_public_key_from_pem`, :func:`ec_private_key_from_pem`
"""

from .ecc import (
    CURVES,
    P256,
    P384,
    SECP256K1,
    Curve,
    ECKeyPair,
    Point,
    deserialize_point,
    ecdh,
    serialize_point,
    sign_ecdsa,
    signature_from_bytes,
    signature_to_bytes,
    verify_ecdsa,
)
from .encoding import (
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
from .number_theory import (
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
from .rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    generate_rsa_keypair,
    rsa_oaep_decrypt,
    rsa_oaep_encrypt,
    rsa_pss_sign,
    rsa_pss_verify,
)

__version__ = "1.0.0"

__all__ = [
    "CURVES",
    "P256",
    "P384",
    "SECP256K1",
    "ECKeyPair",
    "Curve",
    "Point",
    "RSAPrivateKey",
    "RSAPublicKey",
    "__version__",
    "carmichael_lambda",
    "chinese_remainder",
    "deserialize_point",
    "euler_totient",
    "extended_gcd",
    "factorize",
    "gcd",
    "legendre_symbol",
    "mod_inverse",
    "mod_sqrt",
    "ec_private_key_from_pem",
    "ec_private_key_to_pem",
    "ec_public_key_from_pem",
    "ec_public_key_to_pem",
    "ecdh",
    "generate_rsa_keypair",
    "pem_decode",
    "pem_encode",
    "rsa_oaep_decrypt",
    "rsa_oaep_encrypt",
    "rsa_private_key_from_pem",
    "rsa_private_key_to_pem",
    "rsa_public_key_from_pem",
    "rsa_public_key_to_pem",
    "rsa_pss_sign",
    "rsa_pss_verify",
    "serialize_point",
    "sign_ecdsa",
    "signature_from_bytes",
    "signature_to_bytes",
    "verify_ecdsa",
]
