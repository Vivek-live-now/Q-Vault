#ifndef QVAULT_CRYPTO_CORE_H
#define QVAULT_CRYPTO_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

namespace qvault::crypto {

enum class PasswordMode : uint8_t {
  Strong = 0,   // Upper + lower + digits + symbols
  Readable = 1, // Ambiguous chars removed (0/O/o/1/l/I/|/`)
  Pin = 2       // Digits only
};

// Fill buffer using ESP32-S3 hardware TRNG (esp_fill_random).
void random_bytes(uint8_t* out, size_t len);

// Zero sensitive memory in a way the compiler cannot optimize out.
void zeroize(void* ptr, size_t len);

// Constant-time byte slice comparison.
bool constant_time_eq(const uint8_t* a, const uint8_t* b, size_t len);

// Uniform random integer in [0, upper_bound) using rejection sampling (no modulo bias).
uint32_t random_uniform(uint32_t upper_bound);

// Standard HMAC-SHA256 (mbedtls).
bool hmac_sha256(const uint8_t* key, size_t key_len,
                 const uint8_t* data, size_t data_len,
                 uint8_t out[32]);

// RFC 5869 HKDF-SHA256 (implemented over hmac_sha256 for mbedtls 2.x/3.x portability).
bool hkdf_sha256(const uint8_t* salt, size_t salt_len,
                 const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* okm, size_t okm_len);

// RFC 6070 PBKDF2-HMAC-SHA256 (implemented over hmac_sha256 for portability).
bool pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len,
                        const uint8_t* salt, size_t salt_len,
                        uint32_t iterations,
                        uint8_t* out, size_t out_len);

// Derive 32-byte KEK (and optional 32-byte auth key) from master key via HKDF.
bool derive_subkeys(const uint8_t master_key[32],
                    uint8_t kek_out[32],
                    uint8_t* auth_out = nullptr);

// AES-256-GCM authenticated encryption.
bool aes256_gcm_encrypt(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* plaintext, size_t len,
                        uint8_t* ciphertext,
                        uint8_t tag[16]);

// AES-256-GCM authenticated decryption. Returns false on authentication failure.
bool aes256_gcm_decrypt(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ciphertext, size_t len,
                        const uint8_t tag[16],
                        uint8_t* plaintext);

// Generate a password into out_buf (size >= length + 1). Returns false on invalid args.
bool generate_password(PasswordMode mode, size_t length, char* out_buf, size_t out_buf_size);

// Estimate entropy in bits for a given password mode and length.
float estimate_entropy_bits(PasswordMode mode, size_t length);

} // namespace qvault::crypto

#endif // QVAULT_CRYPTO_CORE_H
