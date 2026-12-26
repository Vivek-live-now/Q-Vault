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
// MITM protection, Bonding, and DISPLAY_ONLY 6-digit passkey entry.
// Radio remains completely uninitialized/OFF until start() is called.
class BleHid {
 public:
  bool start(int battery_pct = 100);
  void stop();

  bool is_enabled() const { return enabled_; }
  bool is_ready() const;
  BleStatus status() const;

  // True when NimBLE generated a 6-digit passkey to display on screen.
  bool has_passkey() const { return passkey_active_; }
  uint32_t passkey() const { return passkey_; }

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
  volatile uint32_t passkey_ = 0;
  volatile bool dirty_ = false;
};

} // namespace qvault::ble

#endif // QVAULT_BLE_HID_H
