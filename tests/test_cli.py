"""End-to-end CLI tests."""

from __future__ import annotations

import base64
import subprocess
import sys
from pathlib import Path


def run_cli(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "crypto_system.cli", *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


def test_rsa_cli_roundtrip(tmp_path: Path):
    keys = tmp_path / "keys"
    result = run_cli("rsa", "keygen", "--bits", "1024", "--out", str(keys))
    assert result.returncode == 0, result.stderr
    public_pem = keys / "rsa_public.pem"
    private_pem = keys / "rsa_private.pem"
    assert public_pem.exists() and private_pem.exists()

    message = "Hello, RSA from the CLI!"
    encrypted = run_cli("rsa", "encrypt", "--key", str(public_pem), "--text", message)
    assert encrypted.returncode == 0, encrypted.stderr
    ciphertext_b64 = encrypted.stdout.strip()
    assert base64.b64decode(ciphertext_b64, validate=True)

    decrypted = run_cli("rsa", "decrypt", "--key", str(private_pem), "--ciphertext", ciphertext_b64)
    assert decrypted.returncode == 0, decrypted.stderr
    assert decrypted.stdout.strip() == message

    signed = run_cli("rsa", "sign", "--key", str(private_pem), "--text", message)
    assert signed.returncode == 0, signed.stderr
    signature = signed.stdout.strip()

    verified = run_cli(
        "rsa", "verify", "--key", str(public_pem), "--text", message, "--signature", signature
    )
    assert verified.returncode == 0, verified.stderr
    assert verified.stdout.strip() == "VALID"

    tampered = run_cli(
        "rsa",
        "verify",
        "--key",
        str(public_pem),
        "--text",
        message + "!",
        "--signature",
        signature,
    )
    assert tampered.returncode == 1
    assert tampered.stdout.strip() == "INVALID"


def test_rsa_cli_decrypt_from_stdin(tmp_path: Path):
    keys = tmp_path / "keys"
    assert run_cli("rsa", "keygen", "--bits", "1024", "--out", str(keys)).returncode == 0
    encrypted = run_cli(
        "rsa", "encrypt", "--key", str(keys / "rsa_public.pem"), "--text", "stdin secret"
    )
    decrypted = run_cli(
        "rsa", "decrypt", "--key", str(keys / "rsa_private.pem"), stdin=encrypted.stdout.strip()
    )
    assert decrypted.returncode == 0, decrypted.stderr
    assert decrypted.stdout.strip() == "stdin secret"


def test_ecc_cli_roundtrip(tmp_path: Path):
    keys = tmp_path / "ecc"
    result = run_cli("ecc", "keygen", "--curve", "P-256", "--out", str(keys))
    assert result.returncode == 0, result.stderr
    public_pem = keys / "ecc_public.pem"
    private_pem = keys / "ecc_private.pem"
    assert public_pem.exists() and private_pem.exists()

    message = "Hello, ECDSA from the CLI!"
    signed = run_cli("ecc", "sign", "--key", str(private_pem), "--text", message)
    assert signed.returncode == 0, signed.stderr
    signature = signed.stdout.strip()
    raw = base64.b64decode(signature, validate=True)
    assert len(raw) == 64

    verified = run_cli(
        "ecc", "verify", "--key", str(public_pem), "--text", message, "--signature", signature
    )
    assert verified.returncode == 0, verified.stderr
    assert verified.stdout.strip() == "VALID"

    tampered = run_cli(
        "ecc", "verify", "--key", str(public_pem), "--text", message + "!", "--signature", signature
    )
    assert tampered.returncode == 1
    assert tampered.stdout.strip() == "INVALID"


def test_ecc_cli_ecdh(tmp_path: Path):
    alice_dir = tmp_path / "alice"
    bob_dir = tmp_path / "bob"
    assert run_cli("ecc", "keygen", "--out", str(alice_dir)).returncode == 0
    assert run_cli("ecc", "keygen", "--out", str(bob_dir)).returncode == 0

    alice_secret = run_cli(
        "ecc",
        "ecdh",
        "--key",
        str(alice_dir / "ecc_private.pem"),
        "--peer",
        str(bob_dir / "ecc_public.pem"),
    )
    bob_secret = run_cli(
        "ecc",
        "ecdh",
        "--key",
        str(bob_dir / "ecc_private.pem"),
        "--peer",
        str(alice_dir / "ecc_public.pem"),
    )
    assert alice_secret.returncode == 0, alice_secret.stderr
    assert bob_secret.returncode == 0, bob_secret.stderr
    assert alice_secret.stdout.strip() == bob_secret.stdout.strip()
    assert len(alice_secret.stdout.strip()) == 64  # 32 bytes hex


def test_cli_rejects_invalid_curve(tmp_path: Path):
    result = run_cli("ecc", "keygen", "--curve", "P-999", "--out", str(tmp_path))
    assert result.returncode != 0
    assert "unsupported curve" in (result.stderr + result.stdout)


def test_cli_rejects_tampered_rsa_ciphertext(tmp_path: Path):
    keys = tmp_path / "keys"
    assert run_cli("rsa", "keygen", "--bits", "1024", "--out", str(keys)).returncode == 0
    encrypted = run_cli("rsa", "encrypt", "--key", str(keys / "rsa_public.pem"), "--text", "secret")
    raw = bytearray(base64.b64decode(encrypted.stdout.strip()))
    raw[0] ^= 0xFF
    result = run_cli(
        "rsa",
        "decrypt",
        "--key",
        str(keys / "rsa_private.pem"),
        "--ciphertext",
        base64.b64encode(bytes(raw)).decode(),
    )
    assert result.returncode == 2
    assert "error:" in result.stderr


def test_cli_file_input(tmp_path: Path):
    keys = tmp_path / "keys"
    assert run_cli("rsa", "keygen", "--bits", "1024", "--out", str(keys)).returncode == 0
    message_file = tmp_path / "message.txt"
    message_file.write_text("file based message", encoding="utf-8")
    encrypted = run_cli(
        "rsa",
        "encrypt",
        "--key",
        str(keys / "rsa_public.pem"),
        "--in",
        str(message_file),
    )
    assert encrypted.returncode == 0, encrypted.stderr
    out_file = tmp_path / "plain.txt"
    decrypted = run_cli(
        "rsa",
        "decrypt",
        "--key",
        str(keys / "rsa_private.pem"),
        "--ciphertext",
        encrypted.stdout.strip(),
        "--out",
        str(out_file),
    )
    assert decrypted.returncode == 0, decrypted.stderr
    assert out_file.read_text(encoding="utf-8") == "file based message"
