"""Command-line interface for the RSA + ECC cryptography toolkit.

Examples
--------
Key generation::

    crypto-system rsa keygen --bits 2048 --out keys/
    crypto-system ecc keygen --curve P-256 --out keys/

RSA-OAEP encryption::

    crypto-system rsa encrypt --key keys/rsa_public.pem --text "hello"
    crypto-system rsa decrypt --key keys/rsa_private.pem --ciphertext <base64>

RSA-PSS signature::

    crypto-system rsa sign --key keys/rsa_private.pem --text "hello"
    crypto-system rsa verify --key keys/rsa_public.pem --text "hello" --signature <base64>

ECDSA signature and ECDH key agreement::

    crypto-system ecc sign --key keys/ecc_private.pem --text "hello"
    crypto-system ecc verify --key keys/ecc_public.pem --text "hello" --signature <base64>
    crypto-system ecc ecdh --key alice_private.pem --peer bob_public.pem
"""

from __future__ import annotations

import argparse
import base64
import sys
from pathlib import Path

from .ecc import (
    CURVES,
    ECKeyPair,
    ecdh,
    sign_ecdsa,
    signature_from_bytes,
    verify_ecdsa,
)
from .encoding import (
    ec_private_key_from_pem,
    ec_private_key_to_pem,
    ec_public_key_from_pem,
    ec_public_key_to_pem,
    rsa_private_key_from_pem,
    rsa_private_key_to_pem,
    rsa_public_key_from_pem,
    rsa_public_key_to_pem,
)
from .rsa import (
    generate_rsa_keypair,
    rsa_oaep_decrypt,
    rsa_oaep_encrypt,
    rsa_pss_sign,
    rsa_pss_verify,
)


def _read_bytes(text: str | None, infile: str | None) -> bytes:
    if text is not None:
        return text.encode("utf-8")
    if infile is not None:
        return Path(infile).read_bytes()
    return sys.stdin.buffer.read()


def _out(text: str) -> None:
    print(text)


def _cmd_rsa_keygen(args: argparse.Namespace) -> int:
    private_key, public_key = generate_rsa_keypair(args.bits)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    public_path = out_dir / "rsa_public.pem"
    private_path = out_dir / "rsa_private.pem"
    public_path.write_text(rsa_public_key_to_pem(public_key), encoding="utf-8")
    private_path.write_text(rsa_private_key_to_pem(private_key), encoding="utf-8")
    _out(f"RSA-{args.bits} key pair written to:\n  {public_path}\n  {private_path}")
    return 0


def _cmd_rsa_encrypt(args: argparse.Namespace) -> int:
    public_key = rsa_public_key_from_pem(Path(args.key).read_text(encoding="utf-8"))
    message = _read_bytes(args.text, args.infile)
    ciphertext = rsa_oaep_encrypt(public_key, message)
    _out(base64.b64encode(ciphertext).decode("ascii"))
    return 0


def _cmd_rsa_decrypt(args: argparse.Namespace) -> int:
    private_key = rsa_private_key_from_pem(Path(args.key).read_text(encoding="utf-8"))
    raw = args.ciphertext if args.ciphertext is not None else sys.stdin.read()
    try:
        ciphertext = base64.b64decode(raw.strip(), validate=True)
    except Exception as exc:
        raise SystemExit(f"error: invalid base64 ciphertext ({exc})") from exc
    plaintext = rsa_oaep_decrypt(private_key, ciphertext)
    if args.out:
        Path(args.out).write_bytes(plaintext)
    else:
        sys.stdout.buffer.write(plaintext)
        sys.stdout.buffer.write(b"\n")
    return 0


def _cmd_rsa_sign(args: argparse.Namespace) -> int:
    private_key = rsa_private_key_from_pem(Path(args.key).read_text(encoding="utf-8"))
    message = _read_bytes(args.text, args.infile)
    signature = rsa_pss_sign(private_key, message)
    _out(base64.b64encode(signature).decode("ascii"))
    return 0


def _cmd_rsa_verify(args: argparse.Namespace) -> int:
    public_key = rsa_public_key_from_pem(Path(args.key).read_text(encoding="utf-8"))
    message = _read_bytes(args.text, args.infile)
    try:
        signature = base64.b64decode(args.signature.strip(), validate=True)
    except Exception as exc:
        raise SystemExit(f"error: invalid base64 signature ({exc})") from exc
    valid = rsa_pss_verify(public_key, message, signature)
    _out("VALID" if valid else "INVALID")
    return 0 if valid else 1


def _cmd_ecc_keygen(args: argparse.Namespace) -> int:
    curve = CURVES.get(args.curve)
    if curve is None:
        raise SystemExit(
            f"error: unsupported curve '{args.curve}' (choose from {', '.join(CURVES)})"
        )
    keypair = ECKeyPair.generate(curve)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    public_path = out_dir / "ecc_public.pem"
    private_path = out_dir / "ecc_private.pem"
    public_path.write_text(ec_public_key_to_pem(keypair.public_key), encoding="utf-8")
    private_path.write_text(ec_private_key_to_pem(keypair), encoding="utf-8")
    _out(f"{curve.name} key pair written to:\n  {public_path}\n  {private_path}")
    return 0


def _load_ec_private(path: str) -> ECKeyPair:
    return ec_private_key_from_pem(Path(path).read_text(encoding="utf-8"))


def _cmd_ecc_sign(args: argparse.Namespace) -> int:
    keypair = _load_ec_private(args.key)
    message = _read_bytes(args.text, args.infile)
    r, s = sign_ecdsa(keypair.private_key, message, keypair.curve)
    from .ecc import signature_to_bytes

    signature = signature_to_bytes(r, s, keypair.curve)
    _out(base64.b64encode(signature).decode("ascii"))
    return 0


def _cmd_ecc_verify(args: argparse.Namespace) -> int:
    public_key = ec_public_key_from_pem(Path(args.key).read_text(encoding="utf-8"))
    message = _read_bytes(args.text, args.infile)
    try:
        raw = base64.b64decode(args.signature.strip(), validate=True)
        signature = signature_from_bytes(raw, public_key.curve)
    except Exception as exc:
        raise SystemExit(f"error: invalid signature ({exc})") from exc
    valid = verify_ecdsa(public_key, message, signature, public_key.curve)
    _out("VALID" if valid else "INVALID")
    return 0 if valid else 1


def _cmd_ecc_ecdh(args: argparse.Namespace) -> int:
    keypair = _load_ec_private(args.key)
    peer_public = ec_public_key_from_pem(Path(args.peer).read_text(encoding="utf-8"))
    if peer_public.curve != keypair.curve:
        raise SystemExit("error: key pairs use different curves")
    secret = ecdh(keypair.private_key, peer_public)
    _out(secret.hex())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crypto-system",
        description="RSA (OAEP/PSS) and elliptic-curve (ECDSA/ECDH) cryptography toolkit",
    )
    subparsers = parser.add_subparsers(dest="algorithm", required=True)

    # --- RSA ---
    rsa_parser = subparsers.add_parser("rsa", help="RSA-OAEP encryption and RSA-PSS signatures")
    rsa_sub = rsa_parser.add_subparsers(dest="command", required=True)

    p = rsa_sub.add_parser("keygen", help="generate an RSA key pair")
    p.add_argument("--bits", type=int, default=2048, help="key size in bits (default: 2048)")
    p.add_argument("--out", default="keys", help="output directory (default: keys)")
    p.set_defaults(func=_cmd_rsa_keygen)

    p = rsa_sub.add_parser("encrypt", help="encrypt a message with RSA-OAEP")
    p.add_argument("--key", required=True, help="RSA public key PEM file")
    p.add_argument("--text", help="plaintext string")
    p.add_argument("--in", dest="infile", help="plaintext file")
    p.set_defaults(func=_cmd_rsa_encrypt)

    p = rsa_sub.add_parser("decrypt", help="decrypt an RSA-OAEP ciphertext")
    p.add_argument("--key", required=True, help="RSA private key PEM file")
    p.add_argument("--ciphertext", help="base64 ciphertext (default: read stdin)")
    p.add_argument("--out", help="write plaintext to file instead of stdout")
    p.set_defaults(func=_cmd_rsa_decrypt)

    p = rsa_sub.add_parser("sign", help="sign a message with RSA-PSS")
    p.add_argument("--key", required=True, help="RSA private key PEM file")
    p.add_argument("--text", help="message string")
    p.add_argument("--in", dest="infile", help="message file")
    p.set_defaults(func=_cmd_rsa_sign)

    p = rsa_sub.add_parser("verify", help="verify an RSA-PSS signature")
    p.add_argument("--key", required=True, help="RSA public key PEM file")
    p.add_argument("--signature", required=True, help="base64 signature")
    p.add_argument("--text", help="message string")
    p.add_argument("--in", dest="infile", help="message file")
    p.set_defaults(func=_cmd_rsa_verify)

    # --- ECC ---
    ecc_parser = subparsers.add_parser("ecc", help="ECDSA signatures and ECDH key agreement")
    ecc_sub = ecc_parser.add_subparsers(dest="command", required=True)

    p = ecc_sub.add_parser("keygen", help="generate an elliptic-curve key pair")
    p.add_argument(
        "--curve",
        default="P-256",
        help=f"curve name: {', '.join(CURVES)} (default: P-256)",
    )
    p.add_argument("--out", default="keys", help="output directory (default: keys)")
    p.set_defaults(func=_cmd_ecc_keygen)

    p = ecc_sub.add_parser("sign", help="sign a message with ECDSA (RFC 6979 nonce)")
    p.add_argument("--key", required=True, help="EC private key PEM file")
    p.add_argument("--text", help="message string")
    p.add_argument("--in", dest="infile", help="message file")
    p.set_defaults(func=_cmd_ecc_sign)

    p = ecc_sub.add_parser("verify", help="verify an ECDSA signature")
    p.add_argument("--key", required=True, help="EC public key PEM file")
    p.add_argument("--signature", required=True, help="base64 signature (r||s)")
    p.add_argument("--text", help="message string")
    p.add_argument("--in", dest="infile", help="message file")
    p.set_defaults(func=_cmd_ecc_verify)

    p = ecc_sub.add_parser("ecdh", help="derive an ECDH shared secret")
    p.add_argument("--key", required=True, help="own EC private key PEM file")
    p.add_argument("--peer", required=True, help="peer EC public key PEM file")
    p.set_defaults(func=_cmd_ecc_ecdh)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
