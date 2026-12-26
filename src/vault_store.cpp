#include "vault_store.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <LittleFS.h>
#include <string.h>

#include "crypto_core.h"

namespace qvault::vault {

namespace {

constexpr uint8_t kMagic[4] = {'Q', 'V', 'L', 'T'};
constexpr size_t kHeaderPrefixLen = 48; // magic(4)+ver(1)+kdf(1)+flags(2)+iter(4)+seq(4)+salt(32)
constexpr size_t kMinFileSize = kHeaderPrefixLen +
                                QVAULT_NONCE_SIZE + QVAULT_KEY_SIZE + QVAULT_TAG_SIZE +
                                QVAULT_NONCE_SIZE + 4 + QVAULT_TAG_SIZE;

void write_u16_le(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFU);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
}

void write_u32_le(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFU);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
}

uint16_t read_u16_le(const uint8_t* p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t read_u32_le(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

void zeroize_vec(std::vector<uint8_t>& v) {
  if (!v.empty()) {
    crypto::zeroize(v.data(), v.size());
    v.clear();
  }
}

void safe_copy(char* dst, size_t dst_size, const char* src) {
  if (dst_size == 0) {
    return;
  }
  if (src == nullptr) {
    dst[0] = '\0';
    return;
  }
  strncpy(dst, src, dst_size - 1);
  dst[dst_size - 1] = '\0';
}

} // namespace

void VaultEntry::clear() {
  crypto::zeroize(this, sizeof(*this));
}

VaultStore::~VaultStore() {
  lock();
}

bool VaultStore::begin() {
  if (!LittleFS.begin(true)) {
    mounted_ = false;
    return false;
  }
  mounted_ = true;
  load_lockout();
  // Enforce cooldown across reboots if previous attempts triggered backoff.
  const uint32_t boot_cd = compute_cooldown_ms(lockout_.failed_attempts);
  if (boot_cd > 0) {
    lockout_.cooldown_until_ms = millis() + boot_cd;
  }
  return true;
}

bool VaultStore::exists() const {
  return mounted_ && LittleFS.exists(QVAULT_PATH_VAULT);
}

uint32_t VaultStore::cooldown_remaining_ms(uint32_t now_ms) const {
  if (lockout_.cooldown_until_ms == 0) {
    return 0;
  }
  const int32_t delta = static_cast<int32_t>(lockout_.cooldown_until_ms - now_ms);
  return (delta > 0) ? static_cast<uint32_t>(delta) : 0U;
}

uint32_t VaultStore::compute_cooldown_ms(uint32_t attempts) const {
  if (attempts <= 3) return 0U;
  if (attempts == 4) return 5000U;
  if (attempts == 5) return 15000U;
  if (attempts == 6) return 60000U;
  return 300000U;
}

bool VaultStore::load_lockout() {
  lockout_ = {};
  if (!mounted_ || !LittleFS.exists(QVAULT_PATH_LOCKOUT)) {
    return false;
  }
  File f = LittleFS.open(QVAULT_PATH_LOCKOUT, "r");
  if (!f) {
    return false;
  }
  uint8_t buf[4] = {0};
  const size_t n = f.read(buf, sizeof(buf));
  f.close();
  if (n != sizeof(buf)) {
    return false;
  }
  lockout_.failed_attempts = read_u32_le(buf);
  return true;
}

bool VaultStore::save_lockout() {
  if (!mounted_) {
    return false;
  }
  File f = LittleFS.open(QVAULT_PATH_LOCKOUT, "w");
  if (!f) {
    return false;
  }
  uint8_t buf[4] = {0};
  write_u32_le(buf, lockout_.failed_attempts);
  const size_t written = f.write(buf, sizeof(buf));
  f.flush();
  f.close();
  return written == sizeof(buf);
}

void VaultStore::lock() {
  for (auto& e : entries_) {
    e.clear();
  }
  entries_.clear();
  crypto::zeroize(dek_, sizeof(dek_));
  crypto::zeroize(kek_, sizeof(kek_));
  crypto::zeroize(salt_, sizeof(salt_));
  unlocked_ = false;
}

bool VaultStore::validate_blob_structure(const uint8_t* data, size_t len) const {
  if (data == nullptr || len < kMinFileSize || len > kMinFileSize + QVAULT_MAX_PAYLOAD_BYTES) {
    return false;
  }
  if (memcmp(data, kMagic, 4) != 0 ||
      data[4] != QVAULT_FORMAT_VERSION ||
      data[5] != QVAULT_KDF_PBKDF2_SHA256) {
    return false;
  }
  (void)read_u16_le(data + 6);
  const uint32_t iterations = read_u32_le(data + 8);
  if (iterations == 0 || iterations > 2000000U) {
    return false;
  }
  const size_t payload_len_off = kHeaderPrefixLen +
                                 QVAULT_NONCE_SIZE + QVAULT_KEY_SIZE + QVAULT_TAG_SIZE +
                                 QVAULT_NONCE_SIZE;
  const uint32_t payload_len = read_u32_le(data + payload_len_off);
  const size_t ciphertext_off = payload_len_off + 4;
  if (payload_len > QVAULT_MAX_PAYLOAD_BYTES ||
      ciphertext_off + payload_len + QVAULT_TAG_SIZE != len) {
    return false;
  }
  return true;
}

bool VaultStore::write_atomic(const uint8_t* data, size_t len) {
  if (!mounted_ || data == nullptr || len == 0) {
    return false;
  }
  if (LittleFS.exists(QVAULT_PATH_TMP)) {
    LittleFS.remove(QVAULT_PATH_TMP);
  }
  File f = LittleFS.open(QVAULT_PATH_TMP, "w");
  if (!f) {
    return false;
  }
  const size_t written = f.write(data, len);
  f.flush();
  f.close();
  if (written != len) {
    LittleFS.remove(QVAULT_PATH_TMP);
    return false;
  }

  // Verify size before swapping over the live vault.
  File verify = LittleFS.open(QVAULT_PATH_TMP, "r");
  if (!verify || verify.size() != len) {
    if (verify) verify.close();
    LittleFS.remove(QVAULT_PATH_TMP);
    return false;
  }
  verify.close();

  if (LittleFS.exists(QVAULT_PATH_VAULT)) {
    if (LittleFS.exists(QVAULT_PATH_BAK)) {
      LittleFS.remove(QVAULT_PATH_BAK);
    }
    if (!LittleFS.rename(QVAULT_PATH_VAULT, QVAULT_PATH_BAK)) {
      LittleFS.remove(QVAULT_PATH_TMP);
      return false;
    }
  }
  if (!LittleFS.rename(QVAULT_PATH_TMP, QVAULT_PATH_VAULT)) {
    if (LittleFS.exists(QVAULT_PATH_BAK)) {
      LittleFS.rename(QVAULT_PATH_BAK, QVAULT_PATH_VAULT);
    }
    return false;
  }
  return true;
}

bool VaultStore::encrypt_and_persist(const uint8_t kek[QVAULT_KEY_SIZE],
                                     const uint8_t salt[QVAULT_SALT_SIZE],
                                     uint32_t iterations,
                                     uint32_t seq) {
  JsonDocument doc;
  JsonArray arr = doc["entries"].to<JsonArray>();
  for (const auto& e : entries_) {
    JsonObject obj = arr.add<JsonObject>();
    obj["l"] = e.label;
    obj["u"] = e.username;
    obj["p"] = e.password;
    obj["n"] = e.notes;
  }

  const size_t plain_len = measureJson(doc);
  if (plain_len == 0 || plain_len > QVAULT_MAX_PAYLOAD_BYTES) {
    return false;
  }

  std::vector<uint8_t> plain(plain_len);
  serializeJson(doc, reinterpret_cast<char*>(plain.data()), plain.size());

  const size_t total_len = kHeaderPrefixLen +
                           QVAULT_NONCE_SIZE + QVAULT_KEY_SIZE + QVAULT_TAG_SIZE +
                           QVAULT_NONCE_SIZE + 4 + plain_len + QVAULT_TAG_SIZE;
  std::vector<uint8_t> blob(total_len);

  // Header prefix [0..48)
  size_t off = 0;
  memcpy(blob.data() + off, kMagic, 4); off += 4;
  blob[off++] = QVAULT_FORMAT_VERSION;
  blob[off++] = QVAULT_KDF_PBKDF2_SHA256;
  write_u16_le(blob.data() + off, 0); off += 2;
  write_u32_le(blob.data() + off, iterations); off += 4;
  write_u32_le(blob.data() + off, seq); off += 4;
  memcpy(blob.data() + off, salt, QVAULT_SALT_SIZE); off += QVAULT_SALT_SIZE;

  // Wrap DEK under KEK (AAD = header prefix [0..48))
  uint8_t* kek_nonce = blob.data() + off; off += QVAULT_NONCE_SIZE;
  uint8_t* wrapped_dek = blob.data() + off; off += QVAULT_KEY_SIZE;
  uint8_t* dek_tag = blob.data() + off; off += QVAULT_TAG_SIZE;
  crypto::random_bytes(kek_nonce, QVAULT_NONCE_SIZE);

  bool ok = crypto::aes256_gcm_encrypt(
      kek, kek_nonce,
      blob.data(), kHeaderPrefixLen,
      dek_, QVAULT_KEY_SIZE,
      wrapped_dek, dek_tag);

  // Encrypt payload under DEK (AAD = header prefix || payload_len LE)
  uint8_t* payload_nonce = blob.data() + off; off += QVAULT_NONCE_SIZE;
  write_u32_le(blob.data() + off, static_cast<uint32_t>(plain_len)); off += 4;
  uint8_t* ciphertext = blob.data() + off; off += plain_len;
  uint8_t* payload_tag = blob.data() + off; off += QVAULT_TAG_SIZE;

  if (ok) {
    crypto::random_bytes(payload_nonce, QVAULT_NONCE_SIZE);
    uint8_t payload_aad[kHeaderPrefixLen + 4] = {0};
    memcpy(payload_aad, blob.data(), kHeaderPrefixLen);
    write_u32_le(payload_aad + kHeaderPrefixLen, static_cast<uint32_t>(plain_len));

    ok = crypto::aes256_gcm_encrypt(
        dek_, payload_nonce,
        payload_aad, sizeof(payload_aad),
        plain.data(), plain_len,
        ciphertext, payload_tag);
  }

  zeroize_vec(plain);

  if (ok && off == total_len) {
    ok = write_atomic(blob.data(), blob.size());
  } else {
    ok = false;
  }
  return ok;
}

bool VaultStore::create_new(const uint8_t* secret, size_t secret_len, uint32_t iterations) {
  if (!mounted_ || secret == nullptr || secret_len == 0 || iterations == 0) {
    return false;
  }
  lock();

  uint8_t master_key[QVAULT_KEY_SIZE] = {0};
  crypto::random_bytes(salt_, sizeof(salt_));
  crypto::random_bytes(dek_, sizeof(dek_));

  bool ok = crypto::pbkdf2_hmac_sha256(secret, secret_len, salt_, sizeof(salt_),
                                       iterations, master_key, sizeof(master_key));
  if (ok) {
    ok = crypto::derive_subkeys(master_key, kek_);
  }
  crypto::zeroize(master_key, sizeof(master_key));

  if (ok) {
    iterations_ = iterations;
    seq_ = 1;
    ok = encrypt_and_persist(kek_, salt_, iterations_, seq_);
  }

  if (ok) {
    unlocked_ = true;
    lockout_ = {};
    save_lockout();
  } else {
    lock();
  }
  return ok;
}

UnlockStatus VaultStore::unlock(const uint8_t* secret, size_t secret_len, uint32_t now_ms) {
  if (!mounted_ || !exists()) {
    return UnlockStatus::NotInitialized;
  }
  if (cooldown_remaining_ms(now_ms) > 0) {
    return UnlockStatus::CooldownActive;
  }
  if (secret == nullptr || secret_len == 0) {
    return UnlockStatus::AuthFailed;
  }

  std::vector<uint8_t> blob;
  if (!export_encrypted(blob) || !validate_blob_structure(blob.data(), blob.size())) {
    return UnlockStatus::Corrupted;
  }

  const uint32_t iterations = read_u32_le(blob.data() + 8);
  const uint32_t seq = read_u32_le(blob.data() + 12);
  const uint8_t* salt = blob.data() + 16;

  size_t off = kHeaderPrefixLen;
  const uint8_t* kek_nonce = blob.data() + off; off += QVAULT_NONCE_SIZE;
  const uint8_t* wrapped_dek = blob.data() + off; off += QVAULT_KEY_SIZE;
  const uint8_t* dek_tag = blob.data() + off; off += QVAULT_TAG_SIZE;
  const uint8_t* payload_nonce = blob.data() + off; off += QVAULT_NONCE_SIZE;
  const uint32_t payload_len = read_u32_le(blob.data() + off); off += 4;
  const uint8_t* ciphertext = blob.data() + off; off += payload_len;
  const uint8_t* payload_tag = blob.data() + off;

  uint8_t master_key[QVAULT_KEY_SIZE] = {0};
  uint8_t candidate_kek[QVAULT_KEY_SIZE] = {0};
  uint8_t candidate_dek[QVAULT_KEY_SIZE] = {0};

  const uint32_t t_start = millis();
  const bool kdf_ok = crypto::pbkdf2_hmac_sha256(
      secret, secret_len, salt, QVAULT_SALT_SIZE,
      iterations, master_key, sizeof(master_key)) &&
      crypto::derive_subkeys(master_key, candidate_kek);
  crypto::zeroize(master_key, sizeof(master_key));

  if (!kdf_ok) {
    crypto::zeroize(candidate_kek, sizeof(candidate_kek));
    return UnlockStatus::Corrupted;
  }

  // Unwrap DEK.
  const bool dek_ok = crypto::aes256_gcm_decrypt(
      candidate_kek, kek_nonce,
      blob.data(), kHeaderPrefixLen,
      wrapped_dek, QVAULT_KEY_SIZE,
      dek_tag, candidate_dek);
  last_unlock_ms_ = millis() - t_start;

  if (!dek_ok) {
    crypto::zeroize(candidate_kek, sizeof(candidate_kek));
    crypto::zeroize(candidate_dek, sizeof(candidate_dek));

    ++lockout_.failed_attempts;
    lockout_.cooldown_until_ms = now_ms + compute_cooldown_ms(lockout_.failed_attempts);
    save_lockout();

#if QVAULT_WIPE_ON_MAX_FAIL
    if (lockout_.failed_attempts >= QVAULT_MAX_FAILED_TRIES) {
      wipe();
      return UnlockStatus::Wiped;
    }
#endif
    return UnlockStatus::AuthFailed;
  }

  // Decrypt payload.
  uint8_t payload_aad[kHeaderPrefixLen + 4] = {0};
  memcpy(payload_aad, blob.data(), kHeaderPrefixLen);
  write_u32_le(payload_aad + kHeaderPrefixLen, payload_len);

  std::vector<uint8_t> plain(payload_len + 1, 0);
  const bool payload_ok = crypto::aes256_gcm_decrypt(
      candidate_dek, payload_nonce,
      payload_aad, sizeof(payload_aad),
      ciphertext, payload_len,
      payload_tag, plain.data());

  if (!payload_ok) {
    zeroize_vec(plain);
    crypto::zeroize(candidate_kek, sizeof(candidate_kek));
    crypto::zeroize(candidate_dek, sizeof(candidate_dek));
    return UnlockStatus::Corrupted;
  }

  JsonDocument doc;
  const DeserializationError err = deserializeJson(doc, reinterpret_cast<const char*>(plain.data()), payload_len);
  zeroize_vec(plain);

  if (err) {
    crypto::zeroize(candidate_kek, sizeof(candidate_kek));
    crypto::zeroize(candidate_dek, sizeof(candidate_dek));
    return UnlockStatus::Corrupted;
  }

  lock();
  memcpy(kek_, candidate_kek, sizeof(kek_));
  memcpy(dek_, candidate_dek, sizeof(dek_));
  memcpy(salt_, salt, sizeof(salt_));
  iterations_ = iterations;
  seq_ = seq;
  crypto::zeroize(candidate_kek, sizeof(candidate_kek));
  crypto::zeroize(candidate_dek, sizeof(candidate_dek));

  JsonArrayConst arr = doc["entries"].as<JsonArrayConst>();
  for (JsonObjectConst obj : arr) {
    if (entries_.size() >= QVAULT_MAX_ENTRIES) {
      break;
    }
    VaultEntry entry{};
    safe_copy(entry.label, sizeof(entry.label), obj["l"] | "");
    safe_copy(entry.username, sizeof(entry.username), obj["u"] | "");
    safe_copy(entry.password, sizeof(entry.password), obj["p"] | "");
    safe_copy(entry.notes, sizeof(entry.notes), obj["n"] | "");
    entries_.push_back(entry);
  }

  unlocked_ = true;
  lockout_ = {};
  save_lockout();
  return UnlockStatus::Ok;
}

bool VaultStore::save() {
  if (!unlocked_) {
    return false;
  }
  const uint32_t next_seq = seq_ + 1;
  if (!encrypt_and_persist(kek_, salt_, iterations_, next_seq)) {
    return false;
  }
  seq_ = next_seq;
  return true;
}

bool VaultStore::change_secret(const uint8_t* new_secret, size_t new_secret_len, uint32_t iterations) {
  if (!unlocked_ || new_secret == nullptr || new_secret_len == 0 || iterations == 0) {
    return false;
  }

  uint8_t new_salt[QVAULT_SALT_SIZE] = {0};
  uint8_t new_master[QVAULT_KEY_SIZE] = {0};
  uint8_t new_kek[QVAULT_KEY_SIZE] = {0};
  crypto::random_bytes(new_salt, sizeof(new_salt));

  bool ok = crypto::pbkdf2_hmac_sha256(
      new_secret, new_secret_len, new_salt, sizeof(new_salt),
      iterations, new_master, sizeof(new_master)) &&
      crypto::derive_subkeys(new_master, new_kek);
  crypto::zeroize(new_master, sizeof(new_master));

  if (ok) {
    const uint32_t next_seq = seq_ + 1;
    ok = encrypt_and_persist(new_kek, new_salt, iterations, next_seq);
    if (ok) {
      memcpy(kek_, new_kek, sizeof(kek_));
      memcpy(salt_, new_salt, sizeof(salt_));
      iterations_ = iterations;
      seq_ = next_seq;
    }
  }
  crypto::zeroize(new_kek, sizeof(new_kek));
  crypto::zeroize(new_salt, sizeof(new_salt));
  return ok;
}

bool VaultStore::wipe() {
  lock();
  if (!mounted_) {
    return false;
  }
  if (LittleFS.exists(QVAULT_PATH_VAULT)) LittleFS.remove(QVAULT_PATH_VAULT);
  if (LittleFS.exists(QVAULT_PATH_TMP)) LittleFS.remove(QVAULT_PATH_TMP);
  if (LittleFS.exists(QVAULT_PATH_BAK)) LittleFS.remove(QVAULT_PATH_BAK);
  if (LittleFS.exists(QVAULT_PATH_LOCKOUT)) LittleFS.remove(QVAULT_PATH_LOCKOUT);
  lockout_ = {};
  return true;
}

bool VaultStore::export_encrypted(std::vector<uint8_t>& out) const {
  out.clear();
  if (!exists()) {
    return false;
  }
  File f = LittleFS.open(QVAULT_PATH_VAULT, "r");
  if (!f) {
    return false;
  }
  const size_t file_size = f.size();
  if (file_size < kMinFileSize || file_size > kMinFileSize + QVAULT_MAX_PAYLOAD_BYTES) {
    f.close();
    return false;
  }
  out.resize(file_size);
  const size_t n = f.read(out.data(), file_size);
  f.close();
  if (n != file_size) {
    out.clear();
    return false;
  }
  return true;
}

bool VaultStore::import_encrypted(const uint8_t* data, size_t len) {
  if (!mounted_ || !validate_blob_structure(data, len)) {
    return false;
  }
  lock();
  if (!write_atomic(data, len)) {
    return false;
  }
  lockout_ = {};
  save_lockout();
  return true;
}

bool VaultStore::add_entry(const VaultEntry& entry) {
  if (!unlocked_ || entries_.size() >= QVAULT_MAX_ENTRIES) {
    return false;
  }
  entries_.push_back(entry);
  return save();
}

bool VaultStore::update_entry(size_t index, const VaultEntry& entry) {
  if (!unlocked_ || index >= entries_.size()) {
    return false;
  }
  entries_[index].clear();
  entries_[index] = entry;
  return save();
}

bool VaultStore::delete_entry(size_t index) {
  if (!unlocked_ || index >= entries_.size()) {
    return false;
  }
  entries_[index].clear();
  entries_.erase(entries_.begin() + static_cast<ptrdiff_t>(index));
  return save();
}

} // namespace qvault::vault
