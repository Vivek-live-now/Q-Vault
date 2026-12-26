#ifndef QVAULT_VAULT_STORE_H
#define QVAULT_VAULT_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "qvault_config.h"

namespace qvault::vault {

struct VaultEntry {
  char label[QVAULT_MAX_LABEL_LEN];
  char username[QVAULT_MAX_USER_LEN];
  char password[QVAULT_MAX_PASS_LEN];
  char notes[QVAULT_MAX_NOTES_LEN];

  void clear();
};

struct LockoutState {
  uint32_t failed_attempts = 0;
  uint32_t cooldown_until_ms = 0;
};

enum class UnlockStatus : uint8_t {
  Ok = 0,
  NotInitialized,
  CooldownActive,
  AuthFailed,
  Corrupted,
  Wiped
};

class VaultStore {
 public:
  VaultStore() = default;
  ~VaultStore();

  bool begin();
  bool exists() const;
  bool is_unlocked() const { return unlocked_; }
  uint32_t seq() const { return seq_; }
  uint32_t iterations() const { return iterations_; }
  uint32_t last_unlock_ms() const { return last_unlock_ms_; }
  size_t entry_count() const { return entries_.size(); }

  // Remaining cooldown milliseconds before the next unlock attempt is allowed.
  uint32_t cooldown_remaining_ms(uint32_t now_ms) const;
  uint32_t failed_attempts() const { return lockout_.failed_attempts; }

  // Create a brand new empty vault protected by master_secret (PIN or passphrase).
  bool create_new(const uint8_t* secret, size_t secret_len,
                  uint32_t iterations = QVAULT_KDF_ITERATIONS);

  // Unlock an existing vault from LittleFS.
  UnlockStatus unlock(const uint8_t* secret, size_t secret_len, uint32_t now_ms);

  // Zeroize DEK and all decrypted entries from RAM.
  void lock();

  // Persist current entries atomically to LittleFS using the loaded DEK.
  bool save();

  // Re-wrap the existing DEK under a new secret (without regenerating DEK).
  bool change_secret(const uint8_t* new_secret, size_t new_secret_len,
                     uint32_t iterations = QVAULT_KDF_ITERATIONS);

  // Delete vault files and reset lockout counter.
  bool wipe();

  // Export raw encrypted .qvault bytes (safe even while locked).
  bool export_encrypted(std::vector<uint8_t>& out) const;

  // Validate header/bounds and atomically replace vault with an encrypted .qvault blob.
  bool import_encrypted(const uint8_t* data, size_t len);

  const std::vector<VaultEntry>& entries() const { return entries_; }
  bool add_entry(const VaultEntry& entry);
  bool update_entry(size_t index, const VaultEntry& entry);
  bool delete_entry(size_t index);

 private:
  bool write_atomic(const uint8_t* data, size_t len);
  bool validate_blob_structure(const uint8_t* data, size_t len) const;
  bool load_lockout();
  bool save_lockout();
  uint32_t compute_cooldown_ms(uint32_t attempts) const;
  bool encrypt_and_persist(const uint8_t kek[QVAULT_KEY_SIZE],
                           const uint8_t salt[QVAULT_SALT_SIZE],
                           uint32_t iterations,
                           uint32_t seq);

  bool mounted_ = false;
  bool unlocked_ = false;
  uint8_t dek_[QVAULT_KEY_SIZE] = {0};
  uint8_t kek_[QVAULT_KEY_SIZE] = {0};
  uint8_t salt_[QVAULT_SALT_SIZE] = {0};
  uint32_t iterations_ = QVAULT_KDF_ITERATIONS;
  uint32_t seq_ = 0;
  uint32_t last_unlock_ms_ = 0;
  LockoutState lockout_{};
  std::vector<VaultEntry> entries_{};
};

} // namespace qvault::vault

#endif // QVAULT_VAULT_STORE_H
