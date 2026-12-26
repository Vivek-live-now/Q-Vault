#ifndef QVAULT_CONFIG_H
#define QVAULT_CONFIG_H

#include <stdint.h>

// ============================================================================
// Q-Vault Hardware & Security Policy (M5Stack M5StickS3 / ESP32-S3-PICO-1-N8R8)
// ============================================================================

#ifndef QVAULT_M5STICKS3
#define QVAULT_M5STICKS3 1
#endif

#ifndef QVAULT_ENABLE_BLE
#define QVAULT_ENABLE_BLE 0
#endif

#ifndef QVAULT_ENABLE_FIDO2
#define QVAULT_ENABLE_FIDO2 0
#endif

// Firmware & Vault Format Version
#define QVAULT_FW_VERSION        "0.3.0"
#define QVAULT_FORMAT_VERSION    1U
#define QVAULT_KDF_PBKDF2_SHA256 1U
#define QVAULT_USB_PRODUCT_NAME  "Q-Vault"
#define QVAULT_USB_MANUFACTURER  "Q-Labs"
#define QVAULT_BLE_DEVICE_NAME   "Q-Vault"

// KDF Parameters
// Measured on M5StickS3 ESP32-S3: ~96.6 ms per 1,000 PBKDF2-HMAC-SHA256 iterations.
// 15,000 iter = ~1.45 s on-device unlock; use `qvault_cli.py rewrap` (600k) for offline backups.
#define QVAULT_KDF_ITERATIONS    15000U

// Cryptographic sizes (bytes)
#define QVAULT_KEY_SIZE          32U
#define QVAULT_SALT_SIZE         32U
#define QVAULT_NONCE_SIZE        12U
#define QVAULT_TAG_SIZE          16U

// Vault limits
#define QVAULT_MAX_ENTRIES       64U
#define QVAULT_MAX_PAYLOAD_BYTES 32768U
#define QVAULT_MAX_LABEL_LEN     32U
#define QVAULT_MAX_USER_LEN      64U
#define QVAULT_MAX_PASS_LEN      96U
#define QVAULT_MAX_NOTES_LEN     128U

// Filesystem paths (LittleFS)
#define QVAULT_PATH_VAULT        "/vault.qvault"
#define QVAULT_PATH_TMP          "/vault.tmp"
#define QVAULT_PATH_BAK          "/vault.bak"
#define QVAULT_PATH_LOCKOUT      "/lockout.dat"
#define QVAULT_PATH_SETTINGS     "/settings.json"

// Security policy
#define QVAULT_AUTO_LOCK_MS      (60UL * 1000UL)
#define QVAULT_HID_KEY_DELAY_MS  12U
#define QVAULT_MAX_FAILED_TRIES  8U
#define QVAULT_WIPE_ON_MAX_FAIL  1

// Onboard M5StickS3 Display (ST7789P3 1.14" 135x240 IPS via M5GFX)
#define QVAULT_SCREEN_W          135
#define QVAULT_SCREEN_H          240

// Onboard M5StickS3 Buttons (via M5Unified)
#define QVAULT_BTN_A_PIN         11
#define QVAULT_BTN_B_PIN         12

// Onboard IMU (BMI270 via M5.Imu) — orientation-independent shake-to-lock
#define QVAULT_SHAKE_LOCK_ENABLED 1
#define QVAULT_SHAKE_THRESHOLD_G  2.6f
#define QVAULT_BLE_KEY_DELAY_MS   18U

#endif // QVAULT_CONFIG_H
