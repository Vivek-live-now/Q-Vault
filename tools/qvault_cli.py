#!/usr/bin/env python3
"""Q-Vault v1 companion & offline recovery CLI.

Offline commands (requires `cryptography`):
  init <vault.qvault>
  info <vault.qvault>
  list <vault.qvault>
  add <vault.qvault> [--gen] [--length N]
  rewrap <in.qvault> --out <out.qvault> [--iterations N]
  export-json <vault.qvault>

USB CDC Serial device commands (requires `pyserial`):
  dev-info --port <PORT>
  dev-list --port <PORT>
  dev-add --port <PORT> [--gen] [--length N]
  dev-del --port <PORT> --index <I>
  dev-lock --port <PORT>
  dev-backup --port <PORT> --out <vault.qvault>
  dev-restore --port <PORT> --in <vault.qvault>
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

MAGIC = b"QVLT"
FORMAT_VERSION = 1
KDF_PBKDF2_SHA256 = 1
DEFAULT_ITERATIONS = 100_000
HEADER_PREFIX_LEN = 48
SALT_SIZE = 32
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_PAYLOAD_BYTES = 32768

UPPER_ALL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWER_ALL = "abcdefghijklmnopqrstuvwxyz"
DIGITS_ALL = "0123456789"
SYMBOLS_ALL = "!@#$%^&*()-_=+[]{}.,?/:;~"


def _require_aesgcm() -> Any:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

        return AESGCM
    except ImportError as exc:
        raise SystemExit(
            "Missing dependency: cryptography. Install with: pip install cryptography"
        ) from exc


def _require_serial() -> Any:
    try:
        import serial  # type: ignore

        return serial
    except ImportError as exc:
        raise SystemExit(
            "Missing dependency: pyserial. Install with: pip install pyserial"
        ) from exc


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


def derive_kek(secret: bytes, salt: bytes, iterations: int) -> bytes:
    master_key = hashlib.pbkdf2_hmac("sha256", secret, salt, iterations, dklen=KEY_SIZE)
    return hkdf_sha256(b"", master_key, b"qvault-v1-kek", KEY_SIZE)


def generate_password(length: int = 20) -> str:
    if length < 8 or length > 64:
        raise ValueError("Password length must be between 8 and 64")
    sets = (UPPER_ALL, LOWER_ALL, DIGITS_ALL, SYMBOLS_ALL)
    pool = "".join(sets)
    chars = [s[secrets.randbelow(len(s))] for s in sets]
    chars.extend(pool[secrets.randbelow(len(pool))] for _ in range(length - len(sets)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def pack_vault(
    entries: list[dict[str, str]],
    secret: bytes,
    iterations: int = DEFAULT_ITERATIONS,
    seq: int = 1,
    dek: bytes | None = None,
) -> bytes:
    AESGCM = _require_aesgcm()
    salt = secrets.token_bytes(SALT_SIZE)
    if dek is None:
        dek = secrets.token_bytes(KEY_SIZE)
    kek = derive_kek(secret, salt, iterations)

    plain = json.dumps({"entries": entries}, separators=(",", ":")).encode("utf-8")
    if len(plain) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Vault payload exceeds {MAX_PAYLOAD_BYTES} bytes")

    header_prefix = (
        MAGIC
        + struct.pack("<BBHII", FORMAT_VERSION, KDF_PBKDF2_SHA256, 0, iterations, seq)
        + salt
    )
    assert len(header_prefix) == HEADER_PREFIX_LEN

    kek_nonce = secrets.token_bytes(NONCE_SIZE)
    wrapped_and_tag = AESGCM(kek).encrypt(kek_nonce, dek, header_prefix)
    wrapped_dek, dek_tag = wrapped_and_tag[:-TAG_SIZE], wrapped_and_tag[-TAG_SIZE:]

    payload_nonce = secrets.token_bytes(NONCE_SIZE)
    payload_aad = header_prefix + struct.pack("<I", len(plain))
    ct_and_tag = AESGCM(dek).encrypt(payload_nonce, plain, payload_aad)
    ciphertext, payload_tag = ct_and_tag[:-TAG_SIZE], ct_and_tag[-TAG_SIZE:]

    return (
        header_prefix
        + kek_nonce
        + wrapped_dek
        + dek_tag
        + payload_nonce
        + struct.pack("<I", len(plain))
        + ciphertext
        + payload_tag
    )


def inspect_header(blob: bytes) -> dict[str, Any]:
    min_len = HEADER_PREFIX_LEN + NONCE_SIZE + KEY_SIZE + TAG_SIZE + NONCE_SIZE + 4 + TAG_SIZE
    if len(blob) < min_len:
        raise ValueError("File too small to be a valid .qvault")
    if blob[:4] != MAGIC:
        raise ValueError("Invalid magic bytes")
    version, kdf_id, flags, iterations, seq = struct.unpack("<BBHII", blob[4:16])
    if version != FORMAT_VERSION or kdf_id != KDF_PBKDF2_SHA256:
        raise ValueError(f"Unsupported version/kdf: v={version}, kdf={kdf_id}")
    payload_len_off = HEADER_PREFIX_LEN + NONCE_SIZE + KEY_SIZE + TAG_SIZE + NONCE_SIZE
    payload_len = struct.unpack("<I", blob[payload_len_off : payload_len_off + 4])[0]
    if payload_len > MAX_PAYLOAD_BYTES or payload_len_off + 4 + payload_len + TAG_SIZE != len(blob):
        raise ValueError("Length mismatch / truncated vault")
    return {
        "version": version,
        "kdf_id": kdf_id,
        "flags": flags,
        "iterations": iterations,
        "seq": seq,
        "payload_len": payload_len,
        "total_size": len(blob),
    }


def unpack_vault(blob: bytes, secret: bytes) -> tuple[dict[str, Any], list[dict[str, str]], bytes]:
    AESGCM = _require_aesgcm()
    hdr = inspect_header(blob)
    header_prefix = blob[:HEADER_PREFIX_LEN]
    salt = blob[16:48]

    off = HEADER_PREFIX_LEN
    kek_nonce = blob[off : off + NONCE_SIZE]
    off += NONCE_SIZE
    wrapped_dek = blob[off : off + KEY_SIZE]
    off += KEY_SIZE
    dek_tag = blob[off : off + TAG_SIZE]
    off += TAG_SIZE
    payload_nonce = blob[off : off + NONCE_SIZE]
    off += NONCE_SIZE
    payload_len = struct.unpack("<I", blob[off : off + 4])[0]
    off += 4
    ciphertext = blob[off : off + payload_len]
    off += payload_len
    payload_tag = blob[off : off + TAG_SIZE]

    kek = derive_kek(secret, salt, hdr["iterations"])
    dek = AESGCM(kek).decrypt(kek_nonce, wrapped_dek + dek_tag, header_prefix)

    payload_aad = header_prefix + struct.pack("<I", payload_len)
    plain = AESGCM(dek).decrypt(payload_nonce, ciphertext + payload_tag, payload_aad)
    doc = json.loads(plain.decode("utf-8"))
    entries = doc.get("entries", [])
    return hdr, entries, dek


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".qvault_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def dev_send(port: str, payload: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    serial_mod = _require_serial()
    line = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
    with serial_mod.Serial(port, 115200, timeout=timeout) as ser:
        ser.reset_input_buffer()
        ser.write(line)
        ser.flush()
        raw = ser.readline()
    if not raw:
        raise RuntimeError("No response from device")
    return json.loads(raw.decode("utf-8"))


def prompt_secret(confirm: bool = False) -> bytes:
    s1 = getpass.getpass("Vault PIN / passphrase: ")
    if not s1:
        raise SystemExit("Secret cannot be empty.")
    if confirm:
        s2 = getpass.getpass("Confirm PIN / passphrase: ")
        if s1 != s2:
            raise SystemExit("Secrets do not match.")
    return s1.encode("utf-8")


def prompt_entry(gen: bool, length: int) -> dict[str, str]:
    label = input("Label (e.g. GitHub): ").strip()
    if not label:
        raise SystemExit("Label is required.")
    username = input("Username / email: ").strip()
    if gen:
        password = generate_password(length)
        print(f"Generated password ({length} chars): {password}")
    else:
        password = getpass.getpass("Password: ")
    if not password:
        raise SystemExit("Password is required.")
    notes = input("Notes (optional): ").strip()
    return {"l": label, "u": username, "p": password, "n": notes}


def main() -> int:
    parser = argparse.ArgumentParser(description="Q-Vault v1 companion & recovery CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a new encrypted .qvault file")
    p_init.add_argument("file", type=Path)
    p_init.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)

    p_info = sub.add_parser("info", help="Inspect encrypted .qvault header")
    p_info.add_argument("file", type=Path)

    p_list = sub.add_parser("list", help="List entry labels/usernames from .qvault")
    p_list.add_argument("file", type=Path)

    p_add = sub.add_parser("add", help="Add an entry to a .qvault file")
    p_add.add_argument("file", type=Path)
    p_add.add_argument("--gen", action="store_true")
    p_add.add_argument("--length", type=int, default=20)

    p_exp = sub.add_parser("export-json", help="Decrypt vault entries to stdout JSON")
    p_exp.add_argument("file", type=Path)

    p_rw = sub.add_parser(
        "rewrap",
        help="Re-wrap an offline .qvault backup with a strong passphrase (keeps same DEK)",
    )
    p_rw.add_argument("file", type=Path)
    p_rw.add_argument("--out", type=Path, required=True)
    p_rw.add_argument("--iterations", type=int, default=600_000)
    p_rw.add_argument("--force", action="store_true", help="Allow overwriting an existing --out file")

    p_di = sub.add_parser("dev-info", help="Query connected M5StickS3 status")
    p_di.add_argument("--port", required=True)

    p_dl = sub.add_parser("dev-list", help="List entries on unlocked device (no passwords)")
    p_dl.add_argument("--port", required=True)

    p_da = sub.add_parser("dev-add", help="Add an entry to unlocked device")
    p_da.add_argument("--port", required=True)
    p_da.add_argument("--gen", action="store_true")
    p_da.add_argument("--length", type=int, default=20)

    p_dd = sub.add_parser("dev-del", help="Delete an entry by index on unlocked device")
    p_dd.add_argument("--port", required=True)
    p_dd.add_argument("--index", type=int, required=True)

    p_dk = sub.add_parser("dev-lock", help="Lock the connected device immediately")
    p_dk.add_argument("--port", required=True)

    p_db = sub.add_parser("dev-backup", help="Export encrypted .qvault backup from device")
    p_db.add_argument("--port", required=True)
    p_db.add_argument("--out", type=Path, required=True)

    p_dr = sub.add_parser("dev-restore", help="Import encrypted .qvault backup onto device")
    p_dr.add_argument("--port", required=True)
    p_dr.add_argument("--in", dest="src", type=Path, required=True)

    args = parser.parse_args()

    if args.cmd == "init":
        if args.file.exists():
            raise SystemExit(f"Refusing to overwrite existing file: {args.file}")
        secret = prompt_secret(confirm=True)
        blob = pack_vault([], secret, iterations=args.iterations, seq=1)
        write_atomic(args.file, blob)
        print(f"Created {args.file} ({len(blob)} bytes)")
        return 0

    if args.cmd == "info":
        hdr = inspect_header(args.file.read_bytes())
        print(json.dumps(hdr, indent=2))
        return 0

    if args.cmd == "list":
        secret = prompt_secret()
        hdr, entries, _ = unpack_vault(args.file.read_bytes(), secret)
        print(f"Vault seq={hdr['seq']} entries={len(entries)}")
        for i, e in enumerate(entries):
            print(f"  [{i}] {e.get('l', '')}  ({e.get('u', '')})")
        return 0

    if args.cmd == "add":
        secret = prompt_secret()
        hdr, entries, dek = unpack_vault(args.file.read_bytes(), secret)
        entries.append(prompt_entry(args.gen, args.length))
        blob = pack_vault(entries, secret, iterations=hdr["iterations"], seq=hdr["seq"] + 1, dek=dek)
        write_atomic(args.file, blob)
        print(f"Saved {args.file} (seq={hdr['seq'] + 1}, entries={len(entries)})")
        return 0

    if args.cmd == "export-json":
        print("WARNING: Printing decrypted passwords to stdout.", file=sys.stderr)
        secret = prompt_secret()
        _, entries, _ = unpack_vault(args.file.read_bytes(), secret)
        print(json.dumps({"entries": entries}, indent=2))
        return 0

    if args.cmd == "rewrap":
        if args.out.exists() and not args.force:
            raise SystemExit(f"Refusing to overwrite existing file: {args.out} (pass --force to overwrite)")
        if args.iterations < 1000 or args.iterations > 2_000_000:
            raise SystemExit("--iterations must be between 1000 and 2000000")
        print("Enter CURRENT vault PIN / passphrase:")
        old_secret = prompt_secret()
        hdr, entries, dek = unpack_vault(args.file.read_bytes(), old_secret)
        print("Enter NEW strong backup passphrase:")
        new_secret = prompt_secret(confirm=True)
        blob = pack_vault(entries, new_secret, iterations=args.iterations, seq=hdr["seq"] + 1, dek=dek)
        write_atomic(args.out, blob)
        print(f"Re-wrapped backup written to {args.out} (seq={hdr['seq'] + 1}, iter={args.iterations})")
        return 0

    if args.cmd == "dev-info":
        print(json.dumps(dev_send(args.port, {"cmd": "info"}), indent=2))
        return 0

    if args.cmd == "dev-list":
        print(json.dumps(dev_send(args.port, {"cmd": "list"}), indent=2))
        return 0

    if args.cmd == "dev-add":
        entry = prompt_entry(args.gen, args.length)
        print(json.dumps(dev_send(args.port, {"cmd": "add", **entry}), indent=2))
        return 0

    if args.cmd == "dev-del":
        print(json.dumps(dev_send(args.port, {"cmd": "del", "i": args.index}), indent=2))
        return 0

    if args.cmd == "dev-lock":
        print(json.dumps(dev_send(args.port, {"cmd": "lock"}), indent=2))
        return 0

    if args.cmd == "dev-backup":
        resp = dev_send(args.port, {"cmd": "export"}, timeout=10.0)
        if not resp.get("ok"):
            raise SystemExit(f"Backup failed: {resp}")
        raw = base64.b64decode(resp["data"])
        inspect_header(raw)
        write_atomic(args.out, raw)
        print(f"Saved encrypted backup to {args.out} ({len(raw)} bytes)")
        return 0

    if args.cmd == "dev-restore":
        raw = args.src.read_bytes()
        inspect_header(raw)
        b64 = base64.b64encode(raw).decode("ascii")
        resp = dev_send(args.port, {"cmd": "import", "data": b64}, timeout=10.0)
        print(json.dumps(resp, indent=2))
        return 0 if resp.get("ok") else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
