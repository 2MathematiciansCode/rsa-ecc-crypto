"""ASN.1 DER / PEM serialization for RSA and EC keys.

Produces and parses the standard PEM structures so keys interoperate with
OpenSSL, ``cryptography`` and any TLS tooling:

- RSA public key: SubjectPublicKeyInfo (``-----BEGIN PUBLIC KEY-----``)
- RSA private key: PKCS#8 PrivateKeyInfo (``-----BEGIN PRIVATE KEY-----``)
- EC public key: SubjectPublicKeyInfo with named-curve OID
- EC private key: SEC1 ECPrivateKey (``-----BEGIN EC PRIVATE KEY-----``)

Minimal DER reader/writer only — no external dependencies.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from .ecc import CURVES, ECKeyPair, Point, deserialize_point, serialize_point
from .rsa import RSAPrivateKey, RSAPublicKey

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"

_CURVE_BY_OID = {curve.oid: curve for curve in CURVES.values()}


# ---------------------------------------------------------------------------
# PEM helpers
# ---------------------------------------------------------------------------


def pem_encode(label: str, der: bytes) -> str:
    """Wrap DER bytes in a PEM block."""
    encoded = base64.b64encode(der).decode("ascii")
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def pem_decode(text: str) -> tuple[str, bytes]:
    """Return ``(label, der)`` from a PEM block."""
    lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    if (
        len(lines) < 3
        or not lines[0].startswith("-----BEGIN ")
        or not lines[-1].startswith("-----END ")
    ):
        raise ValueError("Invalid PEM block")
    label = lines[0][len("-----BEGIN ") : -len("-----")]
    end_label = lines[-1][len("-----END ") : -len("-----")]
    if label != end_label:
        raise ValueError("PEM header/footer labels do not match")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except Exception as exc:  # binascii.Error
        raise ValueError("Invalid base64 in PEM block") from exc
    return label, der


# ---------------------------------------------------------------------------
# DER writer
# ---------------------------------------------------------------------------


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def _der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("Negative integers are not supported")
    if value == 0:
        body = b"\x00"
    else:
        body = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if body[0] & 0x80:
            body = b"\x00" + body
    return _der_tlv(0x02, body)


def _der_oid(oid: str) -> bytes:
    parts = [int(part) for part in oid.split(".")]
    if len(parts) < 2 or parts[0] > 2 or (parts[0] < 2 and parts[1] > 39):
        raise ValueError(f"Invalid OID: {oid}")
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part < 0:
            raise ValueError(f"Invalid OID: {oid}")
        chunks = []
        while True:
            chunks.append(part & 0x7F)
            part >>= 7
            if not part:
                break
        chunks.reverse()
        for index, chunk in enumerate(chunks):
            body.append(chunk | (0x80 if index < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(body))


def _der_sequence(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_bit_string(data: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + data)


def _der_octet_string(data: bytes) -> bytes:
    return _der_tlv(0x04, data)


_DER_NULL = b"\x05\x00"


# ---------------------------------------------------------------------------
# DER reader
# ---------------------------------------------------------------------------


def _der_read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("Truncated DER data")
    tag = data[offset]
    first = data[offset + 1]
    offset += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or offset + count > len(data):
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("Truncated DER data")
    return tag, data[offset:end], end


def _der_children(content: bytes) -> list[tuple[int, bytes]]:
    children: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(content):
        tag, value, offset = _der_read_tlv(content, offset)
        children.append((tag, value))
    return children


def _der_parse_integer(content: bytes) -> int:
    if not content:
        raise ValueError("Empty DER integer")
    return int.from_bytes(content, "big")


def _der_parse_oid(content: bytes) -> str:
    if not content:
        raise ValueError("Empty DER OID")
    parts = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    if value:
        raise ValueError("Truncated DER OID")
    return ".".join(str(part) for part in parts)


# ---------------------------------------------------------------------------
# RSA PEM
# ---------------------------------------------------------------------------


def rsa_public_key_to_pem(key: RSAPublicKey) -> str:
    """Encode an RSA public key as SubjectPublicKeyInfo PEM."""
    pkcs1 = _der_sequence(_der_integer(key.n), _der_integer(key.e))
    spki = _der_sequence(
        _der_sequence(_der_oid(OID_RSA_ENCRYPTION), _DER_NULL),
        _der_bit_string(pkcs1),
    )
    return pem_encode("PUBLIC KEY", spki)


def rsa_private_key_to_pem(key: RSAPrivateKey) -> str:
    """Encode an RSA private key as PKCS#8 PrivateKeyInfo PEM."""
    pkcs1 = _der_sequence(
        _der_integer(0),
        _der_integer(key.n),
        _der_integer(key.e),
        _der_integer(key.d),
        _der_integer(key.p),
        _der_integer(key.q),
        _der_integer(key.d % (key.p - 1)),
        _der_integer(key.d % (key.q - 1)),
        _der_integer(pow(key.q, -1, key.p)),
    )
    pkcs8 = _der_sequence(
        _der_integer(0),
        _der_sequence(_der_oid(OID_RSA_ENCRYPTION), _DER_NULL),
        _der_octet_string(pkcs1),
    )
    return pem_encode("PRIVATE KEY", pkcs8)


@dataclass(frozen=True)
class _RSAKeyComponents:
    n: int
    e: int
    d: int
    p: int
    q: int


def _parse_pkcs1_private(content: bytes) -> _RSAKeyComponents:
    children = _der_children(content)
    integers = [_der_parse_integer(value) for tag, value in children if tag == 0x02]
    if len(integers) < 6:
        raise ValueError("Malformed PKCS#1 RSA private key")
    # version, n, e, d, p, q, (dp, dq, qinv)
    return _RSAKeyComponents(*integers[1:6])


def rsa_public_key_from_pem(text: str) -> RSAPublicKey:
    """Parse an RSA public key from SPKI or PKCS#1 PEM."""
    label, der = pem_decode(text)
    if label == "RSA PUBLIC KEY":
        tag, content, _ = _der_read_tlv(der)
        if tag != 0x30:
            raise ValueError("Malformed RSA public key")
        children = _der_children(content)
        if len(children) != 2:
            raise ValueError("Malformed RSA public key")
        return RSAPublicKey(_der_parse_integer(children[0][1]), _der_parse_integer(children[1][1]))
    if label != "PUBLIC KEY":
        raise ValueError(f"Unexpected PEM label for RSA public key: {label}")
    tag, content, _ = _der_read_tlv(der)
    if tag != 0x30:
        raise ValueError("Malformed SubjectPublicKeyInfo")
    children = _der_children(content)
    if len(children) != 2 or children[0][0] != 0x30 or children[1][0] != 0x03:
        raise ValueError("Malformed SubjectPublicKeyInfo")
    algorithm = _der_children(children[0][1])
    if not algorithm or _der_parse_oid(algorithm[0][1]) != OID_RSA_ENCRYPTION:
        raise ValueError("Not an RSA public key")
    bit_string = children[1][1]
    if not bit_string or bit_string[0] != 0:
        raise ValueError("Malformed public key BIT STRING")
    inner_tag, inner_content, _ = _der_read_tlv(bit_string, 1)
    if inner_tag != 0x30:
        raise ValueError("Malformed RSA public key")
    integers = _der_children(inner_content)
    if len(integers) != 2:
        raise ValueError("Malformed RSA public key")
    return RSAPublicKey(_der_parse_integer(integers[0][1]), _der_parse_integer(integers[1][1]))


def rsa_private_key_from_pem(text: str) -> RSAPrivateKey:
    """Parse an RSA private key from PKCS#8 or PKCS#1 PEM."""
    label, der = pem_decode(text)
    if label == "RSA PRIVATE KEY":
        tag, content, _ = _der_read_tlv(der)
        if tag != 0x30:
            raise ValueError("Malformed RSA private key")
        parts = _parse_pkcs1_private(content)
        return RSAPrivateKey(parts.n, parts.e, parts.d, parts.p, parts.q)
    if label != "PRIVATE KEY":
        raise ValueError(f"Unexpected PEM label for RSA private key: {label}")
    tag, content, _ = _der_read_tlv(der)
    if tag != 0x30:
        raise ValueError("Malformed PKCS#8 private key")
    children = _der_children(content)
    if (
        len(children) < 3
        or children[0][0] != 0x02
        or children[1][0] != 0x30
        or children[2][0] != 0x04
    ):
        raise ValueError("Malformed PKCS#8 private key")
    algorithm = _der_children(children[1][1])
    if not algorithm or _der_parse_oid(algorithm[0][1]) != OID_RSA_ENCRYPTION:
        raise ValueError("Not an RSA private key")
    inner_tag, inner_content, _ = _der_read_tlv(children[2][1])
    if inner_tag != 0x30:
        raise ValueError("Malformed PKCS#1 private key")
    parts = _parse_pkcs1_private(inner_content)
    return RSAPrivateKey(parts.n, parts.e, parts.d, parts.p, parts.q)


# ---------------------------------------------------------------------------
# EC PEM
# ---------------------------------------------------------------------------


def ec_public_key_to_pem(point: Point) -> str:
    """Encode an EC public key as SubjectPublicKeyInfo PEM."""
    spki = _der_sequence(
        _der_sequence(_der_oid(OID_EC_PUBLIC_KEY), _der_oid(point.curve.oid)),
        _der_bit_string(serialize_point(point)),
    )
    return pem_encode("PUBLIC KEY", spki)


def ec_public_key_from_pem(text: str) -> Point:
    """Parse an EC public key from SubjectPublicKeyInfo PEM."""
    label, der = pem_decode(text)
    if label != "PUBLIC KEY":
        raise ValueError(f"Unexpected PEM label for EC public key: {label}")
    tag, content, _ = _der_read_tlv(der)
    if tag != 0x30:
        raise ValueError("Malformed SubjectPublicKeyInfo")
    children = _der_children(content)
    if len(children) != 2 or children[0][0] != 0x30 or children[1][0] != 0x03:
        raise ValueError("Malformed SubjectPublicKeyInfo")
    algorithm = _der_children(children[0][1])
    if len(algorithm) != 2 or _der_parse_oid(algorithm[0][1]) != OID_EC_PUBLIC_KEY:
        raise ValueError("Not an EC public key")
    curve = _CURVE_BY_OID.get(_der_parse_oid(algorithm[1][1]))
    if curve is None:
        raise ValueError("Unsupported elliptic curve")
    bit_string = children[1][1]
    if not bit_string or bit_string[0] != 0:
        raise ValueError("Malformed public key BIT STRING")
    return deserialize_point(curve, bit_string[1:])


def ec_private_key_to_pem(key: ECKeyPair) -> str:
    """Encode an EC private key as SEC1 ECPrivateKey PEM (with public key)."""
    private_bytes = key.private_key.to_bytes(key.curve.byte_len, "big")
    body = _der_sequence(
        _der_integer(1),
        _der_octet_string(private_bytes),
        _der_tlv(0xA0, _der_oid(key.curve.oid)),
        _der_tlv(0xA1, _der_bit_string(serialize_point(key.public_key))),
    )
    return pem_encode("EC PRIVATE KEY", body)


def _parse_sec1_private(content: bytes, outer_curve: object | None = None) -> ECKeyPair:
    children = _der_children(content)
    if len(children) < 2 or children[0][0] != 0x02 or children[1][0] != 0x04:
        raise ValueError("Malformed SEC1 EC private key")
    private_key = int.from_bytes(children[1][1], "big")
    curve = outer_curve
    for tag, value in children[2:]:
        if tag == 0xA0:
            oid_tag, oid_content, _ = _der_read_tlv(value)
            if oid_tag != 0x06:
                raise ValueError("Malformed curve OID")
            curve = _CURVE_BY_OID.get(_der_parse_oid(oid_content))
    if curve is None:
        raise ValueError("EC private key does not specify a supported curve")
    return ECKeyPair.from_private_key(private_key, curve)  # type: ignore[arg-type]


def ec_private_key_from_pem(text: str) -> ECKeyPair:
    """Parse an EC private key from SEC1 or PKCS#8 PEM."""
    label, der = pem_decode(text)
    if label == "EC PRIVATE KEY":
        tag, content, _ = _der_read_tlv(der)
        if tag != 0x30:
            raise ValueError("Malformed EC private key")
        return _parse_sec1_private(content)
    if label != "PRIVATE KEY":
        raise ValueError(f"Unexpected PEM label for EC private key: {label}")
    tag, content, _ = _der_read_tlv(der)
    if tag != 0x30:
        raise ValueError("Malformed PKCS#8 private key")
    children = _der_children(content)
    if (
        len(children) < 3
        or children[0][0] != 0x02
        or children[1][0] != 0x30
        or children[2][0] != 0x04
    ):
        raise ValueError("Malformed PKCS#8 private key")
    algorithm = _der_children(children[1][1])
    if len(algorithm) != 2 or _der_parse_oid(algorithm[0][1]) != OID_EC_PUBLIC_KEY:
        raise ValueError("Not an EC private key")
    curve = _CURVE_BY_OID.get(_der_parse_oid(algorithm[1][1]))
    if curve is None:
        raise ValueError("Unsupported elliptic curve")
    inner_tag, inner_content, _ = _der_read_tlv(children[2][1])
    if inner_tag != 0x30:
        raise ValueError("Malformed SEC1 EC private key")
    return _parse_sec1_private(inner_content, curve)
