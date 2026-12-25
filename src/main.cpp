#include <Arduino.h>
#include <M5Unified.h>
#include <stdio.h>

#include "crypto_core.h"
#include "hid_output.h"
#include "qvault_config.h"
#include "ui_views.h"
#include "vault_store.h"

namespace {

enum class Screen : uint8_t {
  Lock = 0,
  Generator = 1,
  Info = 2
};

qvault::vault::VaultStore g_vault;
qvault::hid::HidOutput g_hid;

Screen g_screen = Screen::Lock;
uint32_t g_last_activity_ms = 0;
bool g_needs_redraw = true;

qvault::crypto::PasswordMode g_gen_mode = qvault::crypto::PasswordMode::Strong;
size_t g_gen_len = 16;
char g_generated[65] = {0};
char g_status[24] = {0};

int battery_percent() {
  return M5.Power.getBatteryLevel();
}

void touch_activity() {
  g_last_activity_ms = millis();
}

void clear_generated() {
  qvault::crypto::zeroize(g_generated, sizeof(g_generated));
  g_status[0] = '\0';
}

void regen_password() {
  clear_generated();
  if (!qvault::crypto::generate_password(g_gen_mode, g_gen_len, g_generated, sizeof(g_generated))) {
    snprintf(g_status, sizeof(g_status), "Gen failed");
  }
  g_needs_redraw = true;
}

void cycle_mode() {
  if (g_gen_mode == qvault::crypto::PasswordMode::Strong) {
    g_gen_mode = qvault::crypto::PasswordMode::Readable;
    if (g_gen_len < 12) g_gen_len = 16;
  } else if (g_gen_mode == qvault::crypto::PasswordMode::Readable) {
    g_gen_mode = qvault::crypto::PasswordMode::Pin;
    g_gen_len = 6;
  } else {
    g_gen_mode = qvault::crypto::PasswordMode::Strong;
    g_gen_len = 16;
  }
  regen_password();
}

void cycle_length() {
  if (g_gen_mode == qvault::crypto::PasswordMode::Pin) {
    if (g_gen_len == 4) g_gen_len = 6;
    else if (g_gen_len == 6) g_gen_len = 8;
    else g_gen_len = 4;
  } else {
    if (g_gen_len == 12) g_gen_len = 16;
    else if (g_gen_len == 16) g_gen_len = 24;
    else if (g_gen_len == 24) g_gen_len = 32;
    else g_gen_len = 12;
  }
  regen_password();
}

void lock_and_clear() {
  g_vault.lock();
  clear_generated();
  g_screen = Screen::Lock;
  g_needs_redraw = true;
}

} // namespace

void setup() {
  auto cfg = M5.config();
  cfg.fallback_board = m5::board_t::board_M5StickS3;
  cfg.internal_imu = true;
  cfg.internal_rtc = false;
  cfg.internal_spk = false;
  cfg.internal_mic = false;
  M5.begin(cfg);

  // Wi-Fi and BLE are intentionally NOT initialized in Phase 1 (air-gapped).
  qvault::ui::begin();
  g_vault.begin();
  g_hid.begin();

  touch_activity();
  g_needs_redraw = true;
}

void loop() {
  M5.update();
  const uint32_t now = millis();

  // Auto-lock and zeroize RAM buffers after inactivity.
  if (g_screen != Screen::Lock && (now - g_last_activity_ms) > QVAULT_AUTO_LOCK_MS) {
    lock_and_clear();
  }

  if (g_screen == Screen::Lock) {
    if (M5.BtnA.wasClicked()) {
      touch_activity();
      g_screen = Screen::Generator;
      regen_password();
    } else if (M5.BtnB.wasClicked()) {
      touch_activity();
      g_screen = Screen::Info;
      g_needs_redraw = true;
    }
  } else if (g_screen == Screen::Generator) {
    if (M5.BtnA.wasHold()) {
      touch_activity();
      if (g_hid.type_string(g_generated)) {
        snprintf(g_status, sizeof(g_status), "Typed via USB HID");
      } else {
        snprintf(g_status, sizeof(g_status), "USB HID unavailable");
      }
      g_needs_redraw = true;
    } else if (M5.BtnA.wasClicked()) {
      touch_activity();
      regen_password();
    } else if (M5.BtnB.wasHold()) {
      touch_activity();
      cycle_length();
    } else if (M5.BtnB.wasClicked()) {
      touch_activity();
      cycle_mode();
    } else if (M5.BtnPWR.wasClicked()) {
      lock_and_clear();
    }
  } else if (g_screen == Screen::Info) {
    if (M5.BtnA.wasClicked() || M5.BtnB.wasClicked() || M5.BtnPWR.wasClicked()) {
      touch_activity();
      g_screen = Screen::Lock;
      g_needs_redraw = true;
    }
  }

  if (g_needs_redraw) {
    g_needs_redraw = false;
    const int batt = battery_percent();
    if (g_screen == Screen::Lock) {
      const uint32_t cd_ms = g_vault.cooldown_remaining_ms(now);
      qvault::ui::draw_lock_screen(
          g_vault.exists(),
          g_vault.failed_attempts(),
          (cd_ms + 999U) / 1000U,
          batt);
    } else if (g_screen == Screen::Generator) {
      qvault::ui::draw_generator_screen(
          g_generated,
          g_gen_mode,
          g_gen_len,
          qvault::crypto::estimate_entropy_bits(g_gen_mode, g_gen_len),
          batt,
          g_status);
    } else {
      qvault::ui::draw_notice(
          "INFO",
          g_hid.is_ready() ? "USB HID: Ready" : "USB HID: Off",
          "BLE/WiFi: Disabled");
    }
  }

  delay(10);
}
