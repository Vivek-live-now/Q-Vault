#include <Arduino.h>
#include <M5Unified.h>
#include <stdio.h>
#include <string.h>

#include "crypto_core.h"
#include "hid_output.h"
#include "qvault_config.h"
#include "serial_bridge.h"
#include "ui_views.h"
#include "vault_store.h"

namespace {

constexpr size_t kPinLen = 6;

enum class Screen : uint8_t {
  Lock = 0,
  PinSetup = 1,
  PinConfirm = 2,
  PinUnlock = 3,
  HomeMenu = 4,
  EntryList = 5,
  EntryDetail = 6,
  Generator = 7
};

qvault::vault::VaultStore g_vault;
qvault::hid::HidOutput g_hid;
qvault::serial::SerialBridge g_serial;

Screen g_screen = Screen::Lock;
uint32_t g_last_activity_ms = 0;
uint32_t g_last_cd_sec = 0;
bool g_needs_redraw = true;

// PIN entry buffers (always zeroized after use/cancel/lock)
char g_pin_first[kPinLen + 1] = {0};
char g_pin_buf[kPinLen + 1] = {0};
size_t g_pin_pos = 0;
uint8_t g_pin_digit = 0;

// Menu & browser state
size_t g_home_idx = 0;
size_t g_entry_idx = 0;
size_t g_action_idx = 0;
bool g_reveal_pass = false;
bool g_confirm_del = false;

// Generator state
qvault::crypto::PasswordMode g_gen_mode = qvault::crypto::PasswordMode::Strong;
size_t g_gen_len = 16;
char g_generated[65] = {0};
char g_status[32] = {0};

int battery_percent() {
  return M5.Power.getBatteryLevel();
}

void touch_activity() {
  g_last_activity_ms = millis();
}

void clear_pin_buffers() {
  qvault::crypto::zeroize(g_pin_first, sizeof(g_pin_first));
  qvault::crypto::zeroize(g_pin_buf, sizeof(g_pin_buf));
  g_pin_pos = 0;
  g_pin_digit = 0;
}

void clear_generated() {
  qvault::crypto::zeroize(g_generated, sizeof(g_generated));
}

void set_status(const char* msg) {
  if (msg == nullptr) {
    g_status[0] = '\0';
    return;
  }
  strncpy(g_status, msg, sizeof(g_status) - 1);
  g_status[sizeof(g_status) - 1] = '\0';
}

void regen_password() {
  clear_generated();
  set_status("");
  if (!qvault::crypto::generate_password(g_gen_mode, g_gen_len, g_generated, sizeof(g_generated))) {
    set_status("Gen failed");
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

void lock_and_clear(const char* reason = "") {
  g_vault.lock();
  clear_pin_buffers();
  clear_generated();
  g_reveal_pass = false;
  g_confirm_del = false;
  g_home_idx = 0;
  g_entry_idx = 0;
  g_action_idx = 0;
  set_status(reason);
  g_screen = Screen::Lock;
  g_needs_redraw = true;
}

void begin_pin_screen(Screen target, const char* msg = "") {
  qvault::crypto::zeroize(g_pin_buf, sizeof(g_pin_buf));
  g_pin_pos = 0;
  g_pin_digit = 0;
  set_status(msg);
  g_screen = target;
  g_needs_redraw = true;
}

void submit_pin(uint32_t now) {
  if (g_screen == Screen::PinSetup) {
    memcpy(g_pin_first, g_pin_buf, kPinLen + 1);
    begin_pin_screen(Screen::PinConfirm, "Re-enter to confirm");
    return;
  }

  if (g_screen == Screen::PinConfirm) {
    const bool match = qvault::crypto::constant_time_eq(
        reinterpret_cast<const uint8_t*>(g_pin_first),
        reinterpret_cast<const uint8_t*>(g_pin_buf),
        kPinLen);
    if (!match) {
      clear_pin_buffers();
      begin_pin_screen(Screen::PinSetup, "PIN mismatch");
      return;
    }

    qvault::ui::draw_notice("CREATING", "Deriving key...", "Please wait");
    const bool ok = g_vault.create_new(
        reinterpret_cast<const uint8_t*>(g_pin_buf), kPinLen);
    clear_pin_buffers();
    if (!ok) {
      set_status("Create failed");
      g_screen = Screen::Lock;
    } else {
      set_status("");
      g_home_idx = 0;
      g_screen = Screen::HomeMenu;
    }
    g_needs_redraw = true;
    return;
  }

  if (g_screen == Screen::PinUnlock) {
    qvault::ui::draw_notice("UNLOCKING", "Deriving key...", "Please wait");
    const auto st = g_vault.unlock(
        reinterpret_cast<const uint8_t*>(g_pin_buf), kPinLen, now);
    clear_pin_buffers();

    switch (st) {
      case qvault::vault::UnlockStatus::Ok:
        set_status("");
        g_home_idx = 0;
        g_screen = Screen::HomeMenu;
        break;
      case qvault::vault::UnlockStatus::AuthFailed: {
        char msg[32] = {0};
        snprintf(msg, sizeof(msg), "Wrong PIN (%lu/%u)",
                 static_cast<unsigned long>(g_vault.failed_attempts()),
                 static_cast<unsigned>(QVAULT_MAX_FAILED_TRIES));
        set_status(msg);
        g_screen = Screen::Lock;
        break;
      }
      case qvault::vault::UnlockStatus::CooldownActive:
        set_status("Cooldown active");
        g_screen = Screen::Lock;
        break;
      case qvault::vault::UnlockStatus::Wiped:
        set_status("Vault wiped!");
        g_screen = Screen::Lock;
        break;
      case qvault::vault::UnlockStatus::NotInitialized:
        set_status("No vault found");
        g_screen = Screen::Lock;
        break;
      case qvault::vault::UnlockStatus::Corrupted:
        set_status("Vault corrupted");
        g_screen = Screen::Lock;
        break;
    }
    g_needs_redraw = true;
  }
}

void handle_pin_input(uint32_t now) {
  if (M5.BtnPWR.wasClicked()) {
    touch_activity();
    clear_pin_buffers();
    set_status("");
    g_screen = Screen::Lock;
    g_needs_redraw = true;
    return;
  }
  if (M5.BtnA.wasHold()) {
    touch_activity();
    g_pin_digit = (g_pin_digit == 0) ? 9 : static_cast<uint8_t>(g_pin_digit - 1);
    g_needs_redraw = true;
  } else if (M5.BtnA.wasClicked()) {
    touch_activity();
    g_pin_digit = static_cast<uint8_t>((g_pin_digit + 1) % 10);
    g_needs_redraw = true;
  } else if (M5.BtnB.wasHold()) {
    touch_activity();
    if (g_pin_pos > 0) {
      --g_pin_pos;
      g_pin_buf[g_pin_pos] = '\0';
      g_pin_digit = 0;
      g_needs_redraw = true;
    } else {
      clear_pin_buffers();
      set_status("");
      g_screen = Screen::Lock;
      g_needs_redraw = true;
    }
  } else if (M5.BtnB.wasClicked()) {
    touch_activity();
    g_pin_buf[g_pin_pos++] = static_cast<char>('0' + g_pin_digit);
    g_pin_buf[g_pin_pos] = '\0';
    g_pin_digit = 0;
    if (g_pin_pos >= kPinLen) {
      submit_pin(now);
    } else {
      g_needs_redraw = true;
    }
  }
}

void handle_entry_action() {
  const auto& entries = g_vault.entries();
  if (g_entry_idx >= entries.size()) {
    g_screen = Screen::EntryList;
    g_needs_redraw = true;
    return;
  }
  const auto& entry = entries[g_entry_idx];

  switch (g_action_idx) {
    case 0: // Type password
      set_status(g_hid.type_string(entry.password) ? "Pass typed" : "HID off");
      g_confirm_del = false;
      break;
    case 1: // Type username
      set_status(g_hid.type_string(entry.username) ? "User typed" : "HID off");
      g_confirm_del = false;
      break;
    case 2: // User + Tab + Pass + Enter
      set_status(g_hid.type_macro(entry.username, entry.password, true) ? "Macro typed" : "HID off");
      g_confirm_del = false;
      break;
    case 3: // Reveal / hide
      g_reveal_pass = !g_reveal_pass;
      g_confirm_del = false;
      set_status("");
      break;
    case 4: // Delete (2-step confirmation)
      if (!g_confirm_del) {
        g_confirm_del = true;
        set_status("Tap B again to del");
      } else {
        g_confirm_del = false;
        g_reveal_pass = false;
        g_vault.delete_entry(g_entry_idx);
        if (g_entry_idx > 0 && g_entry_idx >= g_vault.entry_count()) {
          --g_entry_idx;
        }
        set_status("Deleted");
        g_screen = Screen::EntryList;
      }
      break;
  }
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

  // Wi-Fi and BLE remain uninitialized in Phase 1 (air-gapped).
  qvault::ui::begin();
  g_vault.begin();
  g_hid.begin();
  g_serial.begin(115200);

  touch_activity();
  g_needs_redraw = true;
}

void loop() {
  M5.update();
  const uint32_t now = millis();

  if (g_serial.poll(g_vault, g_hid.is_ready())) {
    if (!g_vault.is_unlocked() &&
        (g_screen == Screen::HomeMenu || g_screen == Screen::EntryList || g_screen == Screen::EntryDetail)) {
      lock_and_clear("Locked via USB");
    } else {
      if (g_entry_idx > 0 && g_entry_idx >= g_vault.entry_count()) {
        g_entry_idx = g_vault.entry_count() - 1;
      }
      g_needs_redraw = true;
    }
  }

  // Auto-lock and zeroize sensitive RAM after inactivity.
  if (g_screen != Screen::Lock && (now - g_last_activity_ms) > QVAULT_AUTO_LOCK_MS) {
    lock_and_clear("Auto-locked");
  }

  switch (g_screen) {
    case Screen::Lock: {
      const uint32_t cd_sec = (g_vault.cooldown_remaining_ms(now) + 999U) / 1000U;
      if (cd_sec != g_last_cd_sec) {
        g_last_cd_sec = cd_sec;
        g_needs_redraw = true;
      }
      if (M5.BtnA.wasClicked()) {
        touch_activity();
        if (cd_sec > 0) {
          set_status("Wait for cooldown");
          g_needs_redraw = true;
        } else if (g_vault.exists()) {
          begin_pin_screen(Screen::PinUnlock, "");
        } else {
          clear_pin_buffers();
          begin_pin_screen(Screen::PinSetup, "Choose 6-digit PIN");
        }
      } else if (M5.BtnB.wasClicked()) {
        touch_activity();
        g_screen = Screen::Generator;
        regen_password();
      }
      break;
    }

    case Screen::PinSetup:
    case Screen::PinConfirm:
    case Screen::PinUnlock:
      handle_pin_input(now);
      break;

    case Screen::HomeMenu:
      if (M5.BtnPWR.wasClicked()) {
        lock_and_clear("");
      } else if (M5.BtnA.wasClicked()) {
        touch_activity();
        g_home_idx = (g_home_idx + 1) % 3;
        g_needs_redraw = true;
      } else if (M5.BtnB.wasClicked()) {
        touch_activity();
        if (g_home_idx == 0) {
          g_entry_idx = 0;
          g_screen = Screen::EntryList;
          g_needs_redraw = true;
        } else if (g_home_idx == 1) {
          g_screen = Screen::Generator;
          regen_password();
        } else {
          lock_and_clear("");
        }
      }
      break;

    case Screen::EntryList: {
      const size_t count = g_vault.entry_count();
      if (M5.BtnPWR.wasClicked()) {
        lock_and_clear("");
      } else if (M5.BtnB.wasHold()) {
        touch_activity();
        g_screen = Screen::HomeMenu;
        g_needs_redraw = true;
      } else if (count == 0) {
        if (M5.BtnB.wasClicked()) {
          touch_activity();
          g_screen = Screen::HomeMenu;
          g_needs_redraw = true;
        }
      } else if (M5.BtnA.wasHold()) {
        touch_activity();
        g_entry_idx = (g_entry_idx == 0) ? (count - 1) : (g_entry_idx - 1);
        g_needs_redraw = true;
      } else if (M5.BtnA.wasClicked()) {
        touch_activity();
        g_entry_idx = (g_entry_idx + 1) % count;
        g_needs_redraw = true;
      } else if (M5.BtnB.wasClicked()) {
        touch_activity();
        g_action_idx = 0;
        g_reveal_pass = false;
        g_confirm_del = false;
        set_status("");
        g_screen = Screen::EntryDetail;
        g_needs_redraw = true;
      }
      break;
    }

    case Screen::EntryDetail:
      if (M5.BtnPWR.wasClicked()) {
        lock_and_clear("");
      } else if (M5.BtnB.wasHold()) {
        touch_activity();
        g_reveal_pass = false;
        g_confirm_del = false;
        set_status("");
        g_screen = Screen::EntryList;
        g_needs_redraw = true;
      } else if (M5.BtnA.wasClicked()) {
        touch_activity();
        g_action_idx = (g_action_idx + 1) % 5;
        g_confirm_del = false;
        g_needs_redraw = true;
      } else if (M5.BtnB.wasClicked()) {
        touch_activity();
        handle_entry_action();
      }
      break;

    case Screen::Generator:
      if (M5.BtnPWR.wasClicked()) {
        touch_activity();
        clear_generated();
        set_status("");
        g_screen = g_vault.is_unlocked() ? Screen::HomeMenu : Screen::Lock;
        g_needs_redraw = true;
      } else if (M5.BtnA.wasHold()) {
        touch_activity();
        set_status(g_hid.type_string(g_generated) ? "Typed via USB HID" : "USB HID off");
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
      }
      break;
  }

  if (g_needs_redraw) {
    g_needs_redraw = false;
    const int batt = battery_percent();
    switch (g_screen) {
      case Screen::Lock: {
        const uint32_t cd_sec = (g_vault.cooldown_remaining_ms(now) + 999U) / 1000U;
        qvault::ui::draw_lock_screen(
            g_vault.exists(),
            g_vault.failed_attempts(),
            cd_sec,
            batt,
            g_status);
        break;
      }
      case Screen::PinSetup:
        qvault::ui::draw_pin_screen("SETUP PIN", "Create 6-digit PIN", g_pin_pos, kPinLen, g_pin_digit, batt, g_status);
        break;
      case Screen::PinConfirm:
        qvault::ui::draw_pin_screen("CONFIRM PIN", "Enter PIN again", g_pin_pos, kPinLen, g_pin_digit, batt, g_status);
        break;
      case Screen::PinUnlock:
        qvault::ui::draw_pin_screen("UNLOCK", "Enter your PIN", g_pin_pos, kPinLen, g_pin_digit, batt, g_status);
        break;
      case Screen::HomeMenu:
        qvault::ui::draw_home_menu(g_home_idx, g_vault.entry_count(), g_hid.is_ready(), batt);
        break;
      case Screen::EntryList:
        qvault::ui::draw_entry_list(g_vault.entries(), g_entry_idx, batt);
        break;
      case Screen::EntryDetail:
        if (g_entry_idx < g_vault.entry_count()) {
          qvault::ui::draw_entry_detail(
              g_vault.entries()[g_entry_idx],
              g_action_idx,
              g_reveal_pass,
              g_confirm_del,
              batt,
              g_status);
        }
        break;
      case Screen::Generator:
        qvault::ui::draw_generator_screen(
            g_generated,
            g_gen_mode,
            g_gen_len,
            qvault::crypto::estimate_entropy_bits(g_gen_mode, g_gen_len),
            batt,
            g_status);
        break;
    }
  }

  delay(10);
}
