#include "crypto_core.h"

#include <math.h>
#include <string.h>

#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>

#if __has_include(<esp_random.h>)
#include <esp_random.h>
#else
#include <esp_system.h>
#endif

namespace qvault::crypto {

namespace {

constexpr char kUpperAll[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
constexpr char kLowerAll[] = "abcdefghijklmnopqrstuvwxyz";
constexpr char kDigitsAll[] = "0123456789";
constexpr char kSymbolsAll[] = "!@#$%^&*()-_=+[]{}.,?/:;~";

constexpr char kUpperReadable[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
constexpr char kLowerReadable[] = "abcdefghijkmnpqrstuvwxyz";
constexpr char kDigitsReadable[] = "23456789";
constexpr char kSymbolsReadable[] = "!@#$%^&*-_=+?";

constexpr char kInfoKek[] = "qvault-v1-kek";
constexpr char kInfoAuth[] = "qvault-v1-auth";

char pick_char(const char* set) {
  const size_t n = strlen(set);
  return set[random_uniform(static_cast<uint32_t>(n))];
}

void shuffle_chars(char* buf, size_t len) {
  if (len <= 1) {
    return;
  }
  for (size_t i = len - 1; i > 0; --i) {
    const size_t j = random_uniform(static_cast<uint32_t>(i + 1));
    const char tmp = buf[i];
    buf[i] = buf[j];
    buf[j] = tmp;
  }
}

void write_u32_be(uint8_t out[4], uint32_t v) {
  out[0] = static_cast<uint8_t>((v >> 24) & 0xFFU);
  out[1] = static_cast<uint8_t>((v >> 16) & 0xFFU);
  out[2] = static_cast<uint8_t>((v >> 8) & 0xFFU);
  out[3] = static_cast<uint8_t>(v & 0xFFU);
}

} // namespace

void random_bytes(uint8_t* out, size_t len) {
  if (out == nullptr || len == 0) {
    return;
  }
  esp_fill_random(out, len);
}

void zeroize(void* ptr, size_t len) {
  if (ptr == nullptr || len == 0) {
    return;
  }
  mbedtls_platform_zeroize(ptr, len);
}

bool constant_time_eq(const uint8_t* a, const uint8_t* b, size_t len) {
  if (a == nullptr || b == nullptr) {
    return false;
  }
  uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

uint32_t random_uniform(uint32_t upper_bound) {
  if (upper_bound <= 1U) {
    return 0U;
  }
  const uint32_t threshold = (0U - upper_bound) % upper_bound;
  uint32_t r = 0;
  for (;;) {
    random_bytes(reinterpret_cast<uint8_t*>(&r), sizeof(r));
    if (r >= threshold) {
      return r % upper_bound;
    }
  }
}

bool hmac_sha256(const uint8_t* key, size_t key_len,
                 const uint8_t* data, size_t data_len,
                 uint8_t out[32]) {
  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md_info == nullptr || out == nullptr) {
    return false;
  }
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  bool ok = false;
  if (mbedtls_md_setup(&ctx, md_info, 1) == 0 &&
      mbedtls_md_hmac_starts(&ctx, key, key_len) == 0 &&
      mbedtls_md_hmac_update(&ctx, data, data_len) == 0 &&
      mbedtls_md_hmac_finish(&ctx, out) == 0) {
    ok = true;
  }
  mbedtls_md_free(&ctx);
  return ok;
}

bool hkdf_sha256(const uint8_t* salt, size_t salt_len,
                 const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* okm, size_t okm_len) {
  constexpr size_t kHashLen = 32;
  if (okm == nullptr || okm_len == 0 || okm_len > 255U * kHashLen) {
    return false;
  }

  uint8_t zero_salt[kHashLen] = {0};
  const uint8_t* actual_salt = (salt != nullptr && salt_len > 0) ? salt : zero_salt;
  const size_t actual_salt_len = (salt != nullptr && salt_len > 0) ? salt_len : kHashLen;

  uint8_t prk[kHashLen] = {0};
  if (!hmac_sha256(actual_salt, actual_salt_len, ikm, ikm_len, prk)) {
    zeroize(prk, sizeof(prk));
    return false;
  }

  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  if (md_info == nullptr || mbedtls_md_setup(&ctx, md_info, 1) != 0) {
    mbedtls_md_free(&ctx);
    zeroize(prk, sizeof(prk));
    return false;
  }

  uint8_t t[kHashLen] = {0};
  size_t t_len = 0;
  size_t pos = 0;
  uint8_t counter = 1;
  bool ok = true;

  while (pos < okm_len) {
    if (mbedtls_md_hmac_starts(&ctx, prk, sizeof(prk)) != 0 ||
        (t_len > 0 && mbedtls_md_hmac_update(&ctx, t, t_len) != 0) ||
        (info != nullptr && info_len > 0 && mbedtls_md_hmac_update(&ctx, info, info_len) != 0) ||
        mbedtls_md_hmac_update(&ctx, &counter, 1) != 0 ||
        mbedtls_md_hmac_finish(&ctx, t) != 0) {
      ok = false;
      break;
    }
    t_len = kHashLen;
    const size_t take = (okm_len - pos < kHashLen) ? (okm_len - pos) : kHashLen;
    memcpy(okm + pos, t, take);
    pos += take;
    ++counter;
  }

  mbedtls_md_free(&ctx);
  zeroize(t, sizeof(t));
  zeroize(prk, sizeof(prk));
  return ok;
}

bool pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len,
                        const uint8_t* salt, size_t salt_len,
                        uint32_t iterations,
                        uint8_t* out, size_t out_len) {
  constexpr size_t kHashLen = 32;
  if (out == nullptr || out_len == 0 || iterations == 0) {
    return false;
  }

  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md_info == nullptr) {
    return false;
  }

  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  if (mbedtls_md_setup(&ctx, md_info, 1) != 0) {
    mbedtls_md_free(&ctx);
    return false;
  }

  uint8_t u[kHashLen] = {0};
  uint8_t t[kHashLen] = {0};
  uint8_t block_idx_be[4] = {0};

  size_t pos = 0;
  uint32_t block = 1;
  bool ok = true;

  while (pos < out_len && ok) {
    write_u32_be(block_idx_be, block);

    if (mbedtls_md_hmac_starts(&ctx, password, password_len) != 0 ||
        (salt != nullptr && salt_len > 0 && mbedtls_md_hmac_update(&ctx, salt, salt_len) != 0) ||
        mbedtls_md_hmac_update(&ctx, block_idx_be, sizeof(block_idx_be)) != 0 ||
        mbedtls_md_hmac_finish(&ctx, u) != 0) {
      ok = false;
      break;
    }

    memcpy(t, u, kHashLen);

    for (uint32_t i = 1; i < iterations; ++i) {
      if (mbedtls_md_hmac_reset(&ctx) != 0 ||
          mbedtls_md_hmac_update(&ctx, u, kHashLen) != 0 ||
          mbedtls_md_hmac_finish(&ctx, u) != 0) {
        ok = false;
        break;
      }
      for (size_t j = 0; j < kHashLen; ++j) {
        t[j] ^= u[j];
      }
    }

    if (ok) {
      const size_t take = (out_len - pos < kHashLen) ? (out_len - pos) : kHashLen;
      memcpy(out + pos, t, take);
      pos += take;
      ++block;
    }
  }

  mbedtls_md_free(&ctx);
  zeroize(u, sizeof(u));
  zeroize(t, sizeof(t));
  return ok;
}

bool derive_subkeys(const uint8_t master_key[32],
                    uint8_t kek_out[32],
                    uint8_t* auth_out) {
  if (master_key == nullptr || kek_out == nullptr) {
    return false;
  }
  const bool kek_ok = hkdf_sha256(
      nullptr, 0,
      master_key, 32,
      reinterpret_cast<const uint8_t*>(kInfoKek), sizeof(kInfoKek) - 1,
      kek_out, 32);
  if (!kek_ok) {
    zeroize(kek_out, 32);
    return false;
  }
  if (auth_out != nullptr) {
    const bool auth_ok = hkdf_sha256(
        nullptr, 0,
        master_key, 32,
        reinterpret_cast<const uint8_t*>(kInfoAuth), sizeof(kInfoAuth) - 1,
        auth_out, 32);
    if (!auth_ok) {
      zeroize(kek_out, 32);
      zeroize(auth_out, 32);
      return false;
    }
  }
  return true;
}

bool aes256_gcm_encrypt(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* plaintext, size_t len,
                        uint8_t* ciphertext,
                        uint8_t tag[16]) {
  if (key == nullptr || nonce == nullptr || tag == nullptr) {
    return false;
  }
  if (len > 0 && (plaintext == nullptr || ciphertext == nullptr)) {
    return false;
  }

  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  bool ok = false;
  if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
      mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, len,
                                nonce, 12,
                                aad, aad_len,
                                plaintext, ciphertext,
                                16, tag) == 0) {
    ok = true;
  }
  mbedtls_gcm_free(&ctx);
  return ok;
}

bool aes256_gcm_decrypt(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ciphertext, size_t len,
                        const uint8_t tag[16],
                        uint8_t* plaintext) {
  if (key == nullptr || nonce == nullptr || tag == nullptr) {
    return false;
  }
  if (len > 0 && (ciphertext == nullptr || plaintext == nullptr)) {
    return false;
  }

  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  bool ok = false;
  if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
      mbedtls_gcm_auth_decrypt(&ctx, len,
                               nonce, 12,
                               aad, aad_len,
                               tag, 16,
                               ciphertext, plaintext) == 0) {
    ok = true;
  }
  mbedtls_gcm_free(&ctx);
  if (!ok && len > 0) {
    zeroize(plaintext, len);
  }
  return ok;
}

bool generate_password(PasswordMode mode, size_t length, char* out_buf, size_t out_buf_size) {
  if (out_buf == nullptr || out_buf_size < length + 1) {
    return false;
  }
  if (mode == PasswordMode::Pin) {
    if (length < 4 || length > 16) {
      return false;
    }
    for (size_t i = 0; i < length; ++i) {
      out_buf[i] = pick_char(kDigitsAll);
    }
    out_buf[length] = '\0';
    return true;
  }

  if (length < 8 || length > 64) {
    return false;
  }

  const char* upper = (mode == PasswordMode::Readable) ? kUpperReadable : kUpperAll;
  const char* lower = (mode == PasswordMode::Readable) ? kLowerReadable : kLowerAll;
  const char* digits = (mode == PasswordMode::Readable) ? kDigitsReadable : kDigitsAll;
  const char* symbols = (mode == PasswordMode::Readable) ? kSymbolsReadable : kSymbolsAll;

  // Guarantee at least one character from each class, then fill uniformly.
  out_buf[0] = pick_char(upper);
  out_buf[1] = pick_char(lower);
  out_buf[2] = pick_char(digits);
  out_buf[3] = pick_char(symbols);

  char combined[128] = {0};
  const size_t n_u = strlen(upper);
  const size_t n_l = strlen(lower);
  const size_t n_d = strlen(digits);
  const size_t n_s = strlen(symbols);
  const size_t total = n_u + n_l + n_d + n_s;
  if (total >= sizeof(combined)) {
    zeroize(out_buf, length);
    return false;
  }
  memcpy(combined, upper, n_u);
  memcpy(combined + n_u, lower, n_l);
  memcpy(combined + n_u + n_l, digits, n_d);
  memcpy(combined + n_u + n_l + n_d, symbols, n_s);

  for (size_t i = 4; i < length; ++i) {
    out_buf[i] = combined[random_uniform(static_cast<uint32_t>(total))];
  }
  shuffle_chars(out_buf, length);
  out_buf[length] = '\0';
  return true;
}

float estimate_entropy_bits(PasswordMode mode, size_t length) {
  size_t pool = 0;
  if (mode == PasswordMode::Pin) {
    pool = strlen(kDigitsAll);
  } else if (mode == PasswordMode::Readable) {
    pool = strlen(kUpperReadable) + strlen(kLowerReadable) +
           strlen(kDigitsReadable) + strlen(kSymbolsReadable);
  } else {
    pool = strlen(kUpperAll) + strlen(kLowerAll) +
           strlen(kDigitsAll) + strlen(kSymbolsAll);
  }
  if (pool == 0 || length == 0) {
    return 0.0f;
  }
  return static_cast<float>(length) * (log2f(static_cast<float>(pool)));
}

} // namespace qvault::crypto
