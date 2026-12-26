#ifndef QVAULT_BLE_HID_H
#define QVAULT_BLE_HID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

namespace qvault::ble {

enum class BleStatus : uint8_t {
  Off = 0,
  Advertising,
  ConnectedPairing,
  ConnectedReady
};

// On-demand BLE HID Keyboard using NimBLE with LE Secure Connections (SC),
// MITM protection, Bonding, and DISPLAY_YESNO (Numeric Comparison / Passkey fallback).
// NimBLE is NOT initialized at boot (stays air-gapped until first start()).
// Subsequent stop()/start() disconnect peers and stop/resume advertising WITHOUT
// calling deinit(), keeping IRK/bond keys and GATT handles intact on Android & Windows.
class BleHid {
 public:
  bool start(int battery_pct = 100);
  void stop();

  bool is_enabled() const { return enabled_; }
  bool is_ready() const;
  BleStatus status() const;

  bool has_passkey() const { return passkey_active_; }
  bool needs_confirm() const { return confirm_mode_; }
  uint32_t passkey() const { return passkey_; }

  void respond_confirm(bool accept);
  bool consume_dirty();
  // Call periodically from main loop to send a deferred Security Request on bonded reconnects.
  void poll();

  // Sends keystrokes ONLY when enabled, connected, AND authenticated+encrypted.
  bool type_string(const char* text);
  bool type_macro(const char* username, const char* password, bool press_enter);

  void clear_bonds();
  int bond_count() const;
  bool last_bonded() const { return last_bonded_; }
  bool last_encrypted() const { return last_encrypted_; }
  bool last_authenticated() const { return authenticated_; }
  uint32_t connect_count() const { return connect_count_; }
  uint32_t auth_fail_count() const { return auth_fail_count_; }

 private:
  bool send_hid_key(uint8_t modifier, uint8_t keycode);
  void send_release_all();

  bool initialized_ = false;
  bool enabled_ = false;
  volatile bool connected_ = false;
  volatile bool authenticated_ = false;
  volatile bool last_bonded_ = false;
  volatile bool last_encrypted_ = false;
  volatile bool passkey_active_ = false;
  volatile bool confirm_mode_ = false;
  volatile int8_t confirm_result_ = 0; // 0=waiting, 1=accept, -1=reject
  volatile uint32_t passkey_ = 0;
  volatile bool dirty_ = false;
  volatile bool sec_req_pending_ = false;
  volatile uint32_t conn_time_ms_ = 0;
  volatile uint32_t connect_count_ = 0;
  volatile uint32_t auth_fail_count_ = 0;
};

} // namespace qvault::ble

#endif // QVAULT_BLE_HID_H
