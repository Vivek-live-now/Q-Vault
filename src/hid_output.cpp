#include "hid_output.h"

#include <Arduino.h>
#include <string.h>

#include "qvault_config.h"

#if defined(ARDUINO_USB_MODE) && (ARDUINO_USB_MODE == 0)
#include <USB.h>
#include <USBHIDKeyboard.h>
#define QVAULT_HAS_USB_HID 1
#else
#define QVAULT_HAS_USB_HID 0
#endif

namespace qvault::hid {

namespace {
#if QVAULT_HAS_USB_HID
USBHIDKeyboard g_keyboard;
#endif
} // namespace

bool HidOutput::begin() {
#if QVAULT_HAS_USB_HID
  USB.productName(QVAULT_USB_PRODUCT_NAME);
  USB.manufacturerName(QVAULT_USB_MANUFACTURER);
  g_keyboard.begin();
  USB.begin();
  ready_ = true;
  return true;
#else
  ready_ = false;
  return false;
#endif
}

bool HidOutput::type_string(const char* text) {
#if QVAULT_HAS_USB_HID
  if (!ready_ || text == nullptr) {
    return false;
  }
  const size_t len = strlen(text);
  for (size_t i = 0; i < len; ++i) {
    g_keyboard.write(static_cast<uint8_t>(text[i]));
    delay(QVAULT_HID_KEY_DELAY_MS);
  }
  g_keyboard.releaseAll();
  return true;
#else
  (void)text;
  return false;
#endif
}

bool HidOutput::type_macro(const char* username, const char* password, bool press_enter) {
#if QVAULT_HAS_USB_HID
  if (!ready_) {
    return false;
  }
  if (username != nullptr && username[0] != '\0') {
    type_string(username);
    g_keyboard.write(KEY_TAB);
    delay(80);
  }
  if (password != nullptr && password[0] != '\0') {
    type_string(password);
  }
  if (press_enter) {
    delay(40);
    g_keyboard.write(KEY_RETURN);
  }
  g_keyboard.releaseAll();
  return true;
#else
  (void)username;
  (void)password;
  (void)press_enter;
  return false;
#endif
}

void HidOutput::release_all() {
#if QVAULT_HAS_USB_HID
  if (ready_) {
    g_keyboard.releaseAll();
  }
#endif
}

} // namespace qvault::hid
