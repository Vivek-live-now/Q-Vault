#!/usr/bin/env python3
"""Reference spec checks for Q-Vault v1.

Verifies:
  1. HKDF-SHA256 implementation against RFC 5869 Test Case 1.
  2. PBKDF2-HMAC-SHA256 against known test vector.
  3. Header / AAD packing layout matching docs/ARCHITECTURE.md.
  4. Rejection-sampled password generator modes and entropy estimates.
  5. Full .qvault round-trip & tamper detection (when `cryptography` is installed).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qvault_cli  # noqa: E402

MAGIC = b"QVLT"
FORMAT_VERSION = 1
KDF_PBKDF2_SHA256 = 1

UPPER_ALL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWER_ALL = "abcdefghijklmnopqrstuvwxyz"
DIGITS_ALL = "0123456789"
SYMBOLS_ALL = "!@#$%^&*()-_=+[]{}.,?/:;~"

UPPER_READABLE = "ABCDEFGHJKLMNPQRSTUVWXYZ"
LOWER_READABLE = "abcdefghijkmnpqrstuvwxyz"
DIGITS_READABLE = "23456789"
SYMBOLS_READABLE = "!@#$%^&*-_=+?"


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def pack_header_prefix(iterations: int, seq: int, salt: bytes, flags: int = 0) -> bytes:
    if len(salt) != 32:
        raise ValueError("salt must be 32 bytes")
    prefix = MAGIC + struct.pack("<BBHII", FORMAT_VERSION, KDF_PBKDF2_SHA256, flags, iterations, seq) + salt
    assert len(prefix) == 48
    return prefix


def estimate_entropy_bits(mode: str, length: int) -> float:
    if mode == "pin":
        pool = len(DIGITS_ALL)
    elif mode == "readable":
        pool = len(UPPER_READABLE + LOWER_READABLE + DIGITS_READABLE + SYMBOLS_READABLE)
    else:
        pool = len(UPPER_ALL + LOWER_ALL + DIGITS_ALL + SYMBOLS_ALL)
    return length * math.log2(pool)


def generate_password(mode: str, length: int) -> str:
    if mode == "pin":
        return "".join(DIGITS_ALL[secrets.randbelow(len(DIGITS_ALL))] for _ in range(length))
    if mode == "readable":
        sets = (UPPER_READABLE, LOWER_READABLE, DIGITS_READABLE, SYMBOLS_READABLE)
    else:
        sets = (UPPER_ALL, LOWER_ALL, DIGITS_ALL, SYMBOLS_ALL)
    pool = "".join(sets)
    chars = [s[secrets.randbelow(len(s))] for s in sets]
    chars.extend(pool[secrets.randbelow(len(pool))] for _ in range(length - len(sets)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def test_hkdf_rfc5869_tc1() -> None:
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    got = hkdf_sha256(salt, ikm, info, 42)
    assert got == expected, f"HKDF mismatch: {got.hex()} != {expected.hex()}"


def test_pbkdf2_sha256() -> None:
    expected = bytes.fromhex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    got = hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1, dklen=32)
    assert got == expected, f"PBKDF2 mismatch: {got.hex()} != {expected.hex()}"


def test_header_and_aad() -> None:
    salt = bytes(range(32))
    prefix = pack_header_prefix(iterations=100_000, seq=1, salt=salt)
    assert prefix[:4] == b"QVLT"
    assert prefix[4] == 1
    assert prefix[5] == 1
    assert struct.unpack("<I", prefix[8:12])[0] == 100_000
    assert struct.unpack("<I", prefix[12:16])[0] == 1
    assert prefix[16:48] == salt
    payload_aad = prefix + struct.pack("<I", 128)
    assert len(payload_aad) == 52


def test_password_generator() -> None:
    pw = generate_password("strong", 20)
    assert len(pw) == 20
    assert any(c in UPPER_ALL for c in pw)
    assert any(c in LOWER_ALL for c in pw)
    assert any(c in DIGITS_ALL for c in pw)
    assert any(c in SYMBOLS_ALL for c in pw)
    assert estimate_entropy_bits("strong", 16) > 100.0

    readable = generate_password("readable", 16)
    for bad in ("0", "O", "o", "1", "l", "I", "|", "`"):
        assert bad not in readable

    pin = generate_password("pin", 6)
    assert len(pin) == 6 and pin.isdigit()


def test_vault_roundtrip_optional() -> None:
    try:
        import cryptography  # noqa: F401
        from cryptography.exceptions import InvalidTag
    except ImportError:
        print("SKIP: .qvault AES-256-GCM round-trip (install `cryptography` to enable).")
        return

    sample = [{"l": "GitHub", "u": "user@example.com", "p": "Test!Pass#2026", "n": "demo"}]
    secret = b"123456"
    blob = qvault_cli.pack_vault(sample, secret, iterations=1000, seq=7)
    hdr, out, dek = qvault_cli.unpack_vault(blob, secret)
    assert hdr["seq"] == 7
    assert hdr["iterations"] == 1000
    assert out == sample
    assert len(dek) == 32

    # Wrong PIN must fail authentication.
    try:
        qvault_cli.unpack_vault(blob, b"654321")
        raise AssertionError("Expected InvalidTag for wrong PIN")
    except InvalidTag:
        pass

    # Tampering with header seq (AAD) must fail authentication.
    tampered = bytearray(blob)
    tampered[12] ^= 0x01
    try:
        qvault_cli.unpack_vault(bytes(tampered), secret)
        raise AssertionError("Expected InvalidTag for tampered AAD")
    except InvalidTag:
        pass

    # Tampering with ciphertext byte must fail authentication.
    tampered_ct = bytearray(blob)
    tampered_ct[-17] ^= 0x80
    try:
        qvault_cli.unpack_vault(bytes(tampered_ct), secret)
        raise AssertionError("Expected InvalidTag for tampered ciphertext")
    except InvalidTag:
        pass

    # Re-wrapping under a stronger passphrase keeps identical DEK and invalidates old PIN.
    new_secret = b"correct horse battery staple #2026"
    rewrapped = qvault_cli.pack_vault(out, new_secret, iterations=2000, seq=hdr["seq"] + 1, dek=dek)
    hdr2, out2, dek2 = qvault_cli.unpack_vault(rewrapped, new_secret)
    assert hdr2["seq"] == 8 and hdr2["iterations"] == 2000
    assert dek2 == dek
    assert out2 == sample
    try:
        qvault_cli.unpack_vault(rewrapped, secret)
        raise AssertionError("Expected InvalidTag when opening rewrapped vault with old PIN")
    except InvalidTag:
        pass

    print("OK: .qvault AES-256-GCM round-trip, tamper, and rewrap tests passed.")


def main() -> int:
    test_hkdf_rfc5869_tc1()
    test_pbkdf2_sha256()
    test_header_and_aad()
    test_password_generator()
    test_vault_roundtrip_optional()
    print("OK: HKDF-SHA256, PBKDF2-HMAC-SHA256, .qvault header/AAD, and password generator checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
