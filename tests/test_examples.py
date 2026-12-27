"""End-to-end tests that run the worked-example scripts."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def run_example(name: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(EXAMPLES_DIR / name)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_rsa_worked_example():
    result = run_example("rsa_worked_example.py")
    assert result.returncode == 0, result.stderr
    output = result.stdout
    assert "extended_gcd(240, 46)" in output
    assert "mod_inverse(17, 3120) = 2753" in output
    assert "euler_totient(61 * 53) = φ(3233) = 3120" in output
    assert "d = e⁻¹ mod φ(n) = 2753" in output
    assert "c = m^e mod n = 65^17 mod 3233 = 2790" in output
    assert "m = c^d mod n = 2790^2753 mod 3233 = 65" in output
    assert "h    = qinv*(m1-m2) mod p = 1" in output
    assert "decrypted 'HELLO'  [OK]" in output
    assert "RSA-OAEP round-trip: OK" in output
    assert "RSA-PSS verify:     True  [OK]" in output
    assert "Tampered message:   False  [rejected, OK]" in output
    assert "All RSA worked examples completed successfully." in output


def test_ecc_worked_example():
    result = run_example("ecc_worked_example.py")
    assert result.returncode == 0, result.stderr
    output = result.stdout
    assert "Generator G = (5, 1)" in output
    assert "2G = (6, 3)" in output
    assert "3G = (10, 6)" in output
    assert "19G = O (point at infinity)" in output
    assert "Shared secret (x-coordinate) = 10" in output
    assert "R.x mod n == r -> True  [signature VALID]" in output
    assert "Tampered message 'sample!' -> valid = False  [rejected, OK]" in output
    assert "Alice and Bob agree: True  [OK]" in output
    assert "All ECC worked examples completed successfully." in output
