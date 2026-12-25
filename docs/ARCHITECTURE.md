# Q-Vault Architecture & Format Specification (v1)

## 1. Zero-Knowledge Key Hierarchy

```text
User PIN / Master Password + 32-byte Random Salt
        │
        ▼  PBKDF2-HMAC-SHA256 (default: 100,000 iterations)
    Master Key (32 bytes, RAM only)
        │
        ├──► HKDF-SHA256(info="qvault-v1-kek")
        │         └──► Key Encryption Key / KEK (32 bytes, RAM only)
        │                   │
        │                   ▼  AES-256-GCM unwrap (12-byte nonce, AAD = header prefix)
        │         Random 256-bit Vault Key / DEK (32 bytes, RAM only)
        │                   │
        │                   ▼  AES-256-GCM decrypt (fresh 12-byte nonce, AAD = version|flags|seq)
        │         Plaintext Vault JSON (RAM only, zeroized on lock)
        │
        └──► HKDF-SHA256(info="qvault-v1-auth")  [reserved for future challenge/auth]
```

Notes:
- **Envelope encryption:** Changing the PIN/master password only re-wraps the DEK without re-generating it.
- **No secret keys in code:** Salts, nonces, and the DEK are generated on-device via `esp_fill_random()`.
- **Memory hygiene:** All key buffers and plaintext buffers are wiped via `mbedtls_platform_zeroize()` on lock, error, or idle timeout.
- **No coredumps:** `partitions_8MB.csv` removes the `coredump` partition so a crash never writes decrypted RAM to flash.
- **Portable crypto primitives:** Uses ESP32 built-in `mbedtls` (`SHA-256`, `HMAC-SHA256`, `AES-256-GCM`) with self-contained RFC 5869 HKDF and RFC 6070 PBKDF2 wrappers to stay compatible across mbedtls 2.x and 3.x.

## 2. `.qvault` Binary Format (LittleFS `/vault.qvault`)

All multi-byte integers are **little-endian**.

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 4 | `magic` | ASCII `"QVLT"` (`0x51 0x56 0x4C 0x54`) |
| 4 | 1 | `version` | Format version (`0x01`) |
| 5 | 1 | `kdf_id` | `0x01` = PBKDF2-HMAC-SHA256 |
| 6 | 2 | `flags` | Reserved bitfield (`0x0000`) |
| 8 | 4 | `iterations` | PBKDF2 iteration count |
| 12 | 4 | `seq` | Monotonic vault revision counter |
| 16 | 32 | `salt` | Random per-vault salt |
| 48 | 12 | `kek_nonce` | Random GCM nonce for wrapping DEK |
| 60 | 32 | `wrapped_dek` | Encrypted 256-bit DEK |
| 92 | 16 | `dek_tag` | AES-256-GCM auth tag for `wrapped_dek` |
| 108 | 12 | `payload_nonce` | Random GCM nonce for payload |
| 120 | 4 | `payload_len` | Byte length of `ciphertext` |
| 124 | `N` | `ciphertext` | Encrypted vault JSON |
| `124+N` | 16 | `payload_tag` | AES-256-GCM auth tag for `ciphertext` |

**Associated Data (AAD):**
- For `wrapped_dek`: bytes `[0..48)` (magic, version, kdf_id, flags, iterations, seq, salt).
- For `ciphertext`: bytes `[0..48)` concatenated with `payload_len` (4-byte LE).

This binds KDF parameters, version, revision counter, and payload length to the authentication tags so header tampering or truncation is detected before parsing any JSON.

## 3. Atomic Persistence Protocol

1. Serialize plaintext JSON in RAM buffer (zeroized immediately after encryption).
2. Encrypt with a **fresh random `payload_nonce`**.
3. Write complete `.qvault` image to `/vault.tmp`.
4. Flush and close `/vault.tmp`, verify file size matches expected length.
5. Replace `/vault.qvault` atomically (`LittleFS.remove` old backup if present, rename current to `/vault.bak`, rename `/vault.tmp` to `/vault.qvault`).

## 4. Anti-Brute-Force Policy

Stored separately in `/lockout.dat` (contains only `failed_attempts` and `last_fail_epoch`):
- Attempts 1–3: immediate retry
- Attempts 4–5: 5 s / 15 s cooldown
- Attempts 6–7: 60 s / 300 s cooldown
- Attempt `>= 8`: wipe `/vault.qvault` and `/vault.bak` (configurable in `qvault_config.h`)

> **Hardware caveat:** Software lockout protects against casual guessing, *not* a flash dump prior to enabling ESP32-S3 Flash Encryption, Secure Boot v2, and eFuse HMAC key derivation. Do **not** burn eFuses until firmware development is complete.

## 5. Password Generator Guarantees

- Random bytes come strictly from `esp_fill_random()` (ESP32-S3 hardware TRNG).
- Uniform selection via **rejection sampling** (`limit = 256 - (256 % alphabet_len)`), eliminating modulo bias.
- Character-class guarantee option ensures at least one character from each enabled set, shuffled via Fisher-Yates using the same unbiased RNG.
- Modes:
  - `STRONG`: upper + lower + digits + symbols
  - `READABLE`: omits visually ambiguous chars (`0`, `O`, `o`, `1`, `l`, `I`, `|`, `` ` ``)
  - `PIN`: digits `0-9`
  - (Phase 2: `DICEWARE` using an embedded EFF wordlist)

## 6. Threat Model Summary

**Protects against:**
- Stolen `.qvault` backup file (offline brute force slowed by PBKDF2-HMAC-SHA256 + 256-bit DEK)
- Tampered vault header or ciphertext (AES-256-GCM + AAD)
- Remote wireless attacks in Phase 1 (Wi-Fi and BLE disabled)
- Crash dumps leaking secrets (no `coredump` partition, `CORE_DEBUG_LEVEL=0`)
- Modulo-biased passwords

**Out of scope / future hardening:**
- Physical fault-injection / voltage-glitching attacks (ESP32-S3 is not a certified Secure Element)
- Pre-eFuse flash dumping via USB/UART
- Compromised host OS keylogger capturing what USB/BLE HID types
