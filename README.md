# Q-Vault

Zero-knowledge DIY hardware password manager and password generator for the **M5Stack M5StickS3** (ESP32-S3-PICO-1-N8R8).

> **Security Disclaimer:** Q-Vault is an experimental, unaudited DIY hardware project built for learning and personal experimentation. Do **not** rely on it as the sole storage for critical accounts. Always keep independent, tested offline backups and consider audited managers (KeePassXC, Bitwarden) for everyday high-stakes logins.

## Features (Planned & Scaffolded)

### Phase 1 — Core Air-Gapped Vault (Implemented)
- **Zero-knowledge envelope encryption** using ESP32 built-in `mbedtls` (PBKDF2-HMAC-SHA256 → HKDF-SHA256 → AES-256-GCM key wrapping of a random 256-bit DEK)
- **On-device 6-digit PIN setup & unlock UI** (`BtnA` +1 / hold -1, `BtnB` next / hold back, `PWR` cancel/lock)
- **Vault browser & action menu** (`Type Pass`, `Type User`, `User+Tab+Pass` macro, masked/reveal toggle, 2-step delete)
- **Hardware TRNG password creator** (`esp_fill_random`) with rejection sampling (zero modulo bias), readable mode (omits `0/O/1/l/I`), PIN mode, and live entropy estimate
- **Atomic LittleFS storage** (`vault.tmp` → verify → swap) with no `coredump` partition
- **Anti-brute-force guard** with escalating retry cooldowns (persisted across reboots) and wipe threshold
- **RAM zeroization** (`mbedtls_platform_zeroize`) on lock and auto-lock timeout
- **USB HID keyboard output** (TinyUSB mode, `ARDUINO_USB_MODE=0`)
- **Framed USB CDC serial bridge** (`info`, `export`/`import` encrypted `.qvault`, and unlocked `list`/`add`/`del`/`lock` — never exports plaintext passwords)
- **Python companion & offline recovery CLI** ([tools/qvault_cli.py](tools/qvault_cli.py))
- **Air-gapped by default** (Wi-Fi and BLE left uninitialized)

### Phase 2 — Wireless, Security Polish & QoL (Implemented in v0.2.0)
- **On-demand BLE HID** (`NimBLE-Arduino`, **LE Secure Connections + MITM + Bonding + `DISPLAY_ONLY` 6-digit passkey**). Radio stays completely OFF until enabled from `HOME`, and shuts down immediately on lock/auto-lock/shake-lock (bonds preserved in NVS)
- **Custom USB device name (`Q-Vault`)** in Android/PC physical keyboard settings
- **Safer `User+Tab+Pass` macro** (no auto-Enter to prevent accidental submits in single-line fields)
- **BMI270 shake-to-lock** (orientation-independent acceleration magnitude while unlocked)
- **On-device `Change PIN`** (re-wraps existing 256-bit DEK with fresh salt) & **`Save Last Gen`** (saves generated password directly from `HOME`)
- **PBKDF2 timing readout** (`last_unlock_ms` in `dev-info`) for tuning `QVAULT_KDF_ITERATIONS`
- **`rewrap` CLI command** to protect offline `.qvault` backups with a strong passphrase (`600,000` iterations default)

### Phase 3 — Passkeys & Hardware Hardening (Planned)
- **Diceware passphrases** (embedded EFF wordlist) & **TOTP 2FA codes** (RFC 6238 with USB time sync)
- **USB FIDO2 / CTAP2** security key mode (`USAGE_PAGE 0xF1D0`, ECDSA P-256)
- Final irreversible ESP32-S3 Flash Encryption, Secure Boot v2 & eFuse HMAC key binding

## Hardware

- **Board:** M5Stack M5StickS3 (`ESP32-S3-PICO-1-N8R8`, 8 MB Flash, 8 MB Octal PSRAM)
- **Display:** 1.14" ST7789P3 135×240 IPS (via `M5Unified`)
- **Buttons:** `BtnA` (GPIO 11 — cycle/action), `BtnB` (GPIO 12 — select/back), `BtnPWR` (power/lock)
- **No external bulk:** Designed to run on the bare M5StickS3 (USB-C + optional on-demand BLE HID)

## Repository Layout

```text
Q-Vault/
├── .github/workflows/platformio.yml   # CI build + Python vector checks
├── docs/ARCHITECTURE.md               # Crypto hierarchy, vault format & threat model
├── include/
│   ├── qvault_config.h                # Hardware, KDF, and security policy constants
│   ├── crypto_core.h                  # TRNG, KDF, HKDF, AES-256-GCM, password generator
│   ├── vault_store.h                  # Envelope-encrypted vault & atomic LittleFS I/O
│   ├── hid_output.h                   # USB HID keyboard output wrapper
│   └── ui_views.h                     # M5StickS3 135x240 display views
├── src/
│   ├── crypto_core.cpp
│   ├── vault_store.cpp
│   ├── hid_output.cpp
│   ├── ui_views.cpp
│   └── main.cpp
├── tools/
│   └── qvault_spec_check.py           # Stdlib RFC 5869/6070 + generator checks
├── partitions_8MB.csv                 # Custom 8 MB table (no coredump partition)
└── platformio.ini
```

## Build & Verify

```bash
# Run Python crypto test-vector & password-generator checks
python3 tools/qvault_spec_check.py

# Offline .qvault recovery / management CLI (requires `pip install cryptography`)
python3 tools/qvault_cli.py init my.qvault
python3 tools/qvault_cli.py add my.qvault --gen --length 20
python3 tools/qvault_cli.py list my.qvault

# Encrypted USB backup / restore (requires `pip install pyserial`)
python3 tools/qvault_cli.py dev-info --port /dev/ttyACM0
python3 tools/qvault_cli.py dev-backup --port /dev/ttyACM0 --out backup.qvault

# Build firmware (PlatformIO)
pio run -e m5stack-sticks3
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the exact cryptographic design and `.qvault` format specification.

## Publishing Safely

This repository follows **Kerckhoffs's principle**: the source code is safe to make public. **Never commit** `.qvault` files, LittleFS dumps, `backups/`, `secrets.h`, or ESP32-S3 Secure Boot / Flash Encryption keys (all excluded in `.gitignore`).
