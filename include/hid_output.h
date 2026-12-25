#ifndef QVAULT_HID_OUTPUT_H
#define QVAULT_HID_OUTPUT_H

#include <stdbool.h>
#include <stddef.h>

namespace qvault::hid {

class HidOutput {
 public:
  bool begin();
  bool is_ready() const { return ready_; }

  // Type a null-terminated ASCII string with pacing so host OS doesn't drop keys.
  bool type_string(const char* text);

  // Type username -> Tab -> password -> optional Enter.
  bool type_macro(const char* username, const char* password, bool press_enter);

  // Release any stuck modifier/key states.
  void release_all();

 private:
  bool ready_ = false;
};

} // namespace qvault::hid

#endif // QVAULT_HID_OUTPUT_H
