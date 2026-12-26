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
// Radio remains completely uninitialized/OFF until start() is called.
class BleHid {
 public:
  bool start(int battery_pct = 100);
  void stop();

  bool is_enabled() const { return enabled_; }
  bool is_ready() const;
  BleStatus status() const;

  // True when NimBLE wants a 6-digit passkey / comparison code displayed.
  bool has_passkey() const { return passkey_active_; }
  bool needs_confirm() const { return confirm_mode_; }
  uint32_t passkey() const { return passkey_; }

  // User decision for numeric comparison pairing (called from main loop).
  void respond_confirm(bool accept);

  // Returns true once if connection/pairing state changed since the last call.
  bool consume_dirty();

  // Sends keystrokes ONLY when connected AND authenticated+encrypted.
  bool type_string(const char* text);
  bool type_macro(const char* username, const char* password, bool press_enter);

  // Drop stored BLE bonds (useful when resetting/retiring a paired host).
  void clear_bonds();

 private:
  bool send_hid_key(uint8_t modifier, uint8_t keycode);
  void send_release_all();

  bool enabled_ = false;
  volatile bool connected_ = false;
  volatile bool authenticated_ = false;
  volatile bool passkey_active_ = false;
  volatile bool confirm_mode_ = false;
  volatile int8_t confirm_result_ = 0; // 0=waiting, 1=accept, -1=reject
  volatile uint32_t passkey_ = 0;
  volatile bool dirty_ = false;
};

} // namespace qvault::ble

#endif // QVAULT_BLE_HID_H
