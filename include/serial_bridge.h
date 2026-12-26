#ifndef QVAULT_SERIAL_BRIDGE_H
#define QVAULT_SERIAL_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <string>

#include "ble_hid.h"
#include "vault_store.h"

namespace qvault::serial {

// Non-blocking line-delimited JSON bridge over USB CDC Serial.
// Security rule: NEVER exports plaintext passwords over serial.
// Only encrypted .qvault blobs may be exported or imported.
class SerialBridge {
 public:
  void begin(unsigned long baud = 115200);

  // Poll incoming bytes. Returns true if vault state or lock state changed (caller should redraw).
  bool poll(vault::VaultStore& vault, bool hid_ready, ble::BleHid* ble = nullptr);

 private:
  bool handle_line(vault::VaultStore& vault, bool hid_ready, ble::BleHid* ble);
  void send_error(const char* code);

  std::string rx_buf_;
  bool overflow_ = false;
};

} // namespace qvault::serial

#endif // QVAULT_SERIAL_BRIDGE_H
