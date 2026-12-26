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

### Phase 2 — Wireless, IMU Security, Themes & Power (v0.3.0)
- **Scrambled IMU Tilt Keypad (default):** 3×4 numeric grid shuffled via `esp_fill_random()` on every unlock to defeat both **click-count acoustic attacks** and **wrist-tilt shoulder surfing**. Accelerometer-driven (no gyro drift) with EMA smoothing, border hysteresis, 55 ms press-freeze, `Hold A` re-center, and `Hold B` instant mode toggle (`IMU Scramb` / `IMU Fixed` / `Classic`)
- **Settings page (`/settings.json`):** Accessible from `HOME` or `Hold B` on the Lock screen — zero secrets stored
- **5 Themes (`Sakura` default):** `Sakura`, `Matcha`, `Boba`, `Cyber`, and `Retro` with live preview
- **Soft constant-pitch audio:** `M5.Speaker` (`Soft` default / `Chime` / `Mute`) — identical tone & duration on every PIN digit so audio never leaks the PIN
- **Energy efficiency:** Dynamic CPU scaling (`Eco 80 MHz` default / `160 MHz` / `240 MHz`) with automatic **240 MHz boost strictly during PBKDF2**, brightness control (`20–95%`), idle screen dimming, and smart sleep (deep sleep on battery when Lock screen is idle & radio/USB off; screen-off when USB-connected)
- **On-demand BLE HID** (`NimBLE-Arduino`, **LE Secure Connections + MITM + Bonding + Numeric Comparison**). Radio stays OFF until enabled from `HOME`, shuts down on lock/auto-lock/shake-lock *(Note: some Android phones suppress auto-reconnect after peripheral-initiated disconnect — tap `Q-Vault` in Bluetooth settings to reconnect silently using the saved bond)*
- **Custom USB names (`Q-Vault` / `Q-Labs Q-Vault`)**, safer no-auto-Enter `User+Tab+Pass` macro, **BMI270 shake-to-lock**, **`Change PIN`**, **`Save Last Gen`**, `last_unlock_ms` telemetry (`1,450 ms` at `15,000` iter), and **`rewrap`** CLI (`600,000` iter default for offline backups)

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
