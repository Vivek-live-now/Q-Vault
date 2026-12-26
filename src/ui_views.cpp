#include "ui_views.h"

#include <M5Unified.h>
#include <stdio.h>
#include <string.h>

#include "qvault_config.h"

namespace qvault::ui {

namespace {

settings::ThemeId g_theme_id = settings::ThemeId::Sakura;
settings::ThemeColors g_t = settings::theme_colors(settings::ThemeId::Sakura);

const char* mode_label(crypto::PasswordMode mode) {
  switch (mode) {
    case crypto::PasswordMode::Strong:
      return "STRONG";
    case crypto::PasswordMode::Readable:
      return "READABLE";
    case crypto::PasswordMode::Pin:
      return "PIN";
  }
  return "STRONG";
}

const char* ble_status_label(ble::BleStatus st) {
  switch (st) {
    case ble::BleStatus::Off:
      return "OFF";
    case ble::BleStatus::Advertising:
      return "ADV";
    case ble::BleStatus::ConnectedPairing:
      return "PAIR";
    case ble::BleStatus::ConnectedReady:
      return "READY";
  }
  return "OFF";
}

void draw_petal_dot(int cx, int cy, uint16_t color) {
  auto& d = M5.Display;
  d.fillCircle(cx, cy - 2, 1, color);
  d.fillCircle(cx, cy + 2, 1, color);
  d.fillCircle(cx - 2, cy, 1, color);
  d.fillCircle(cx + 2, cy, 1, color);
}

void draw_header(const char* title, int battery_pct, bool locked_badge) {
  auto& d = M5.Display;
  d.fillRect(0, 0, d.width(), 22, g_t.card);
  d.setTextColor(g_t.accent, g_t.card);
  d.setTextSize(1);
  d.setCursor(6, 7);
  d.print(title);

  if (g_theme_id == settings::ThemeId::Sakura) {
    draw_petal_dot(d.width() - 44, 11, g_t.accent);
  }

  char right[16] = {0};
  if (battery_pct >= 0) {
    snprintf(right, sizeof(right), "%d%%", battery_pct);
  } else {
    snprintf(right, sizeof(right), locked_badge ? "LCK" : "OK");
  }
  d.setTextColor(locked_badge ? g_t.warn : g_t.ok, g_t.card);
  d.setCursor(d.width() - 32, 7);
  d.print(right);
}

void draw_footer(const char* left, const char* right) {
  auto& d = M5.Display;
  const int y = d.height() - 18;
  d.fillRect(0, y, d.width(), 18, g_t.card);
  d.setTextSize(1);
  d.setTextColor(g_t.muted, g_t.card);
  d.setCursor(5, y + 5);
  d.print(left);
  d.setCursor(d.width() / 2 + 2, y + 5);
  d.print(right);
}

void print_clipped(int x, int y, const char* text, size_t max_chars, uint16_t fg, uint16_t bg) {
  auto& d = M5.Display;
  char buf[32] = {0};
  if (text == nullptr) text = "";
  const size_t n = strlen(text);
  const size_t cap = (max_chars < sizeof(buf) - 1) ? max_chars : sizeof(buf) - 1;
  if (n > cap && cap > 2) {
    memcpy(buf, text, cap - 2);
    buf[cap - 2] = '.';
    buf[cap - 1] = '.';
    buf[cap] = '\0';
  } else {
    const size_t take = (n < cap) ? n : cap;
    memcpy(buf, text, take);
    buf[take] = '\0';
  }
  d.setTextColor(fg, bg);
  d.setCursor(x, y);
  d.print(buf);
}

} // namespace

void begin() {
  M5.Display.setRotation(0); // Portrait 135x240 on M5StickS3
  set_theme(settings::ThemeId::Sakura);
  set_brightness_pct(70);
  M5.Display.fillScreen(g_t.bg);
}

void set_theme(settings::ThemeId id) {
  g_theme_id = id;
  g_t = settings::theme_colors(id);
}

void set_brightness_pct(uint8_t pct) {
  M5.Display.setBrightness(settings::brightness_to_raw(pct));
}

void draw_lock_screen(bool has_vault,
                      uint32_t failed_attempts,
                      uint32_t cooldown_sec,
                      int battery_pct,
                      const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header("Q-VAULT", battery_pct, true);

  if (g_theme_id == settings::ThemeId::Sakura) {
    draw_petal_dot(118, 44, g_t.accent);
    draw_petal_dot(106, 56, g_t.muted);
  }

  d.setTextSize(2);
  d.setTextColor(g_t.text, g_t.bg);
  d.setCursor(14, 42);
  d.print("LOCKED");

  d.setTextSize(1);
  d.setTextColor(g_t.ok, g_t.bg);
  d.setCursor(10, 68);
  d.print("AIR-GAP: RADIO OFF");

  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(10, 88);
  d.print(has_vault ? "Vault: Present" : "Vault: Not created");

  d.setCursor(10, 104);
  d.printf("FW: v%s  %s", QVAULT_FW_VERSION, settings::theme_name(g_theme_id));

  if (failed_attempts > 0) {
    d.setTextColor(g_t.danger, g_t.bg);
    d.setCursor(10, 126);
    d.printf("Failed: %lu/%u",
             static_cast<unsigned long>(failed_attempts),
             static_cast<unsigned>(QVAULT_MAX_FAILED_TRIES));
  }

  if (cooldown_sec > 0) {
    d.setTextColor(g_t.warn, g_t.bg);
    d.setCursor(10, 146);
    d.printf("Wait: %lu s", static_cast<unsigned long>(cooldown_sec));
  } else {
    d.setTextColor(g_t.accent, g_t.bg);
    d.setCursor(10, 146);
    d.print(has_vault ? "BtnA: Unlock PIN" : "BtnA: Create Vault");
    d.setCursor(10, 162);
    d.print("BtnB: Pass Gen");
    d.setTextColor(g_t.muted, g_t.bg);
    d.setCursor(10, 178);
    d.print("Hold B: Settings");
  }

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(g_t.warn, g_t.bg);
    d.setCursor(10, 198);
    d.print(status_msg);
  }

  draw_footer(has_vault ? "A:OPEN" : "A:INIT", "B:GEN");
}

void draw_pin_screen(const char* title,
                     const char* subtitle,
                     size_t filled_len,
                     size_t total_len,
                     uint8_t current_digit,
                     int battery_pct,
                     const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(title, battery_pct, true);

  d.setTextSize(1);
  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(10, 32);
  if (subtitle != nullptr) d.print(subtitle);

  const int slot_w = 17;
  const int gap = 4;
  const int total_w = static_cast<int>(total_len) * slot_w + static_cast<int>(total_len - 1) * gap;
  const int start_x = (d.width() - total_w) / 2;
  const int slot_y = 64;

  for (size_t i = 0; i < total_len; ++i) {
    const int x = start_x + static_cast<int>(i) * (slot_w + gap);
    const bool is_active = (i == filled_len);
    const uint16_t border = is_active ? g_t.accent : (i < filled_len ? g_t.ok : g_t.muted);
    d.fillRoundRect(x, slot_y, slot_w, 30, 3, g_t.card);
    d.drawRoundRect(x, slot_y, slot_w, 30, 3, border);

    d.setTextSize(2);
    if (i < filled_len) {
      d.setTextColor(g_t.ok, g_t.card);
      d.setCursor(x + 3, slot_y + 7);
      d.print("*");
    } else if (is_active) {
      d.setTextColor(g_t.text, g_t.card);
      d.setCursor(x + 3, slot_y + 7);
      d.printf("%u", static_cast<unsigned>(current_digit));
    }
  }

  d.setTextSize(1);
  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(10, 114);
  d.print("A: +1   Hold A: -1");
  d.setCursor(10, 130);
  d.print("B: Next Hold B: Mode");
  d.setCursor(10, 146);
  d.print("PWR: Cancel");

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(g_t.warn, g_t.bg);
    d.setCursor(10, 180);
    d.print(status_msg);
  }

  draw_footer("A:DIGIT", "B:OK");
}

void draw_imu_pin_screen(const char* title,
                         const int8_t* layout,
                         uint8_t hovered_cell,
                         bool scrambled,
                         size_t filled_len,
                         size_t total_len,
                         int battery_pct,
                         const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(title, battery_pct, true);

  // PIN dots bar across top.
  const int dot_gap = 15;
  const int dots_w = static_cast<int>(total_len - 1) * dot_gap;
  const int dot_x0 = (d.width() - dots_w) / 2;
  for (size_t i = 0; i < total_len; ++i) {
    const int cx = dot_x0 + static_cast<int>(i) * dot_gap;
    if (i < filled_len) {
      d.fillCircle(cx, 33, 4, g_t.ok);
    } else {
      d.drawCircle(cx, 33, 4, g_t.muted);
    }
  }

  // 3x4 IMU-driven keypad grid.
  constexpr int kCellW = 39;
  constexpr int kCellH = 31;
  constexpr int kGap = 4;
  const int grid_w = 3 * kCellW + 2 * kGap;
  const int x0 = (d.width() - grid_w) / 2;
  const int y0 = 46;

  for (uint8_t i = 0; i < 12; ++i) {
    const int col = i % 3;
    const int row = i / 3;
    const int x = x0 + col * (kCellW + kGap);
    const int y = y0 + row * (kCellH + kGap);
    const bool active = (i == hovered_cell);
    const uint16_t bg = active ? g_t.sel : g_t.card;
    const uint16_t border = active ? g_t.accent : g_t.card;
    d.fillRoundRect(x, y, kCellW, kCellH, 5, bg);
    if (active) {
      d.drawRoundRect(x, y, kCellW, kCellH, 5, border);
    }

    const int8_t code = (layout != nullptr) ? layout[i] : 0;
    if (code >= 0) {
      d.setTextSize(2);
      d.setTextColor(active ? g_t.text : g_t.accent, bg);
      d.setCursor(x + 14, y + 8);
      d.printf("%d", static_cast<int>(code));
    } else if (code == keypad::kKeyBackspace) {
      d.setTextSize(1);
      d.setTextColor(active ? g_t.warn : g_t.muted, bg);
      d.setCursor(x + 10, y + 12);
      d.print("DEL");
    } else {
      d.setTextSize(1);
      d.setTextColor(active ? g_t.ok : g_t.muted, bg);
      d.setCursor(x + 13, y + 12);
      d.print("OK");
    }
  }

  d.setTextSize(1);
  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(g_t.warn, g_t.bg);
    d.setCursor(8, 190);
    d.print(status_msg);
  } else {
    d.setTextColor(g_t.muted, g_t.bg);
    d.setCursor(8, 190);
    d.print(scrambled ? "TILT:AIM  HOLD A:CTR" : "FIXED     HOLD A:CTR");
  }
  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(8, 204);
  d.print("Hold B: Mode PWR:Exit");

  draw_footer("A:TAP", "B:DEL");
}

void draw_settings_screen(const settings::AppSettings& s,
                          size_t selected,
                          int battery_pct,
                          const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header("SETTINGS", battery_pct, false);

  char row_theme[26] = {0};
  char row_bright[26] = {0};
  char row_sound[26] = {0};
  char row_pad[26] = {0};
  char row_cpu[26] = {0};
  char row_lock[26] = {0};
  char row_sleep[26] = {0};

  snprintf(row_theme, sizeof(row_theme), "Theme: %s", settings::theme_name(s.theme));
  snprintf(row_bright, sizeof(row_bright), "Bright: %u%%", static_cast<unsigned>(s.brightness_pct));
  snprintf(row_sound, sizeof(row_sound), "Sound: %s", settings::sound_name(s.sound));
  snprintf(row_pad, sizeof(row_pad), "Pad: %s", settings::keypad_name(s.keypad));
  snprintf(row_cpu, sizeof(row_cpu), "CPU: %s", settings::cpu_name(s.cpu));
  snprintf(row_lock, sizeof(row_lock), "Lock: %us", static_cast<unsigned>(s.auto_lock_sec));
  if (s.sleep_sec == 0) snprintf(row_sleep, sizeof(row_sleep), "Sleep: Off");
  else snprintf(row_sleep, sizeof(row_sleep), "Sleep: %us", static_cast<unsigned>(s.sleep_sec));

  const char* items[8] = {
      row_theme, row_bright, row_sound, row_pad, row_cpu, row_lock, row_sleep, "< Back"};

  int y = 26;
  d.setTextSize(1);
  for (size_t i = 0; i < 8; ++i) {
    const bool active = (i == selected);
    const uint16_t bg = active ? g_t.sel : g_t.card;
    d.fillRoundRect(5, y, d.width() - 10, 20, 4, bg);
    if (active) {
      d.drawRoundRect(5, y, d.width() - 10, 20, 4, g_t.accent);
    }
    print_clipped(10, y + 6, items[i], 20, active ? g_t.text : g_t.muted, bg);
    y += 22;
  }

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(g_t.ok, g_t.bg);
    d.setCursor(8, 205);
    d.print(status_msg);
  }

  draw_footer("A:NEXT", "B:SET");
}

void draw_home_menu(size_t selected,
                    size_t entry_count,
                    bool usb_ready,
                    bool use_ble,
                    ble::BleStatus ble_status,
                    bool has_saved_gen,
                    int battery_pct,
                    const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(use_ble ? "HOME [BLE]" : "HOME [USB]", battery_pct, false);

  char vault_label[24] = {0};
  snprintf(vault_label, sizeof(vault_label), "Vault (%u)", static_cast<unsigned>(entry_count));

  char ble_label[24] = {0};
  snprintf(ble_label, sizeof(ble_label), "BLE: %s", ble_status_label(ble_status));

  char out_label[24] = {0};
  snprintf(out_label, sizeof(out_label), "Type via: %s", use_ble ? "BLE" : "USB");

  const char* items[8] = {
      vault_label,
      "Pass Gen",
      ble_label,
      out_label,
      "Settings",
      "Change PIN",
      "Lock Now",
      "Save Last Gen"};
  const size_t count = has_saved_gen ? 8 : 7;

  int y = 26;
  d.setTextSize(1);
  for (size_t i = 0; i < count; ++i) {
    const bool active = (i == selected);
    const uint16_t bg = active ? g_t.sel : g_t.card;
    d.fillRoundRect(6, y, d.width() - 12, 19, 4, bg);
    if (active) {
      d.drawRoundRect(6, y, d.width() - 12, 19, 4, g_t.accent);
    }
    d.setTextColor(active ? g_t.text : g_t.muted, bg);
    d.setCursor(12, y + 6);
    d.print(items[i]);
    y += 21;
  }

  d.setTextColor(usb_ready ? g_t.ok : g_t.warn, g_t.bg);
  d.setCursor(8, 200);
  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.print(status_msg);
  } else {
    d.printf("USB:%s  BLE:%s", usb_ready ? "OK" : "NO", ble_status_label(ble_status));
  }

  draw_footer("A:NEXT", "B:OPEN");
}

void draw_entry_list(const std::vector<vault::VaultEntry>& entries,
                     size_t selected,
                     bool use_ble,
                     int battery_pct) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(use_ble ? "ENTRIES [BLE]" : "ENTRIES [USB]", battery_pct, false);

  if (entries.empty()) {
    d.setTextSize(1);
    d.setTextColor(g_t.muted, g_t.bg);
    d.setCursor(12, 82);
    d.print("No entries yet.");
    d.setCursor(12, 102);
    d.print("Add via USB serial");
    d.setCursor(12, 116);
    d.print("or Pass Gen.");
    draw_footer("B:BACK", "PWR:LCK");
    return;
  }

  constexpr size_t kMaxVisible = 7;
  size_t start = 0;
  if (selected >= kMaxVisible) {
    start = selected - kMaxVisible + 1;
  }

  d.setTextSize(1);
  int y = 30;
  for (size_t i = start; i < entries.size() && i < start + kMaxVisible; ++i) {
    const bool active = (i == selected);
    const uint16_t bg = active ? g_t.sel : g_t.card;
    d.fillRoundRect(6, y, d.width() - 12, 24, 4, bg);
    if (active) {
      d.drawRoundRect(6, y, d.width() - 12, 24, 4, g_t.accent);
    }
    print_clipped(12, y + 8, entries[i].label, 18, active ? g_t.text : g_t.muted, bg);
    y += 26;
  }

  draw_footer("A:MOVE", "B:OPEN");
}

void draw_entry_detail(const vault::VaultEntry& entry,
                       size_t action_idx,
                       bool reveal_password,
                       bool confirm_delete,
                       bool use_ble,
                       int battery_pct,
                       const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(use_ble ? "ENTRY [BLE]" : "ENTRY [USB]", battery_pct, false);

  d.setTextSize(1);
  print_clipped(8, 28, entry.label, 19, g_t.accent, g_t.bg);
  print_clipped(8, 42, entry.username, 19, g_t.muted, g_t.bg);

  d.fillRoundRect(6, 58, d.width() - 12, 34, 4, g_t.card);
  if (reveal_password) {
    print_clipped(12, 70, entry.password, 18, g_t.ok, g_t.card);
  } else {
    char masked[24] = {0};
    snprintf(masked, sizeof(masked), "******** (%u)", static_cast<unsigned>(strlen(entry.password)));
    d.setTextColor(g_t.text, g_t.card);
    d.setCursor(12, 70);
    d.print(masked);
  }

  const char* actions[5] = {
      "Type Pass",
      "Type User",
      "User+Tab+Pass",
      reveal_password ? "Hide Pass" : "Reveal Pass",
      confirm_delete ? "CONFIRM DEL?" : "Delete Entry"};

  int y = 100;
  for (size_t i = 0; i < 5; ++i) {
    const bool active = (i == action_idx);
    const uint16_t bg = active ? (i == 4 && confirm_delete ? g_t.danger : g_t.sel) : g_t.card;
    d.fillRoundRect(8, y, d.width() - 16, 18, 3, bg);
    d.setTextColor(active ? g_t.text : g_t.muted, bg);
    d.setCursor(14, y + 5);
    d.print(actions[i]);
    y += 20;
  }

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(g_t.ok, g_t.bg);
    d.setCursor(8, 204);
    d.print(status_msg);
  }

  draw_footer("A:NEXT", "B:RUN");
}

void draw_generator_screen(const char* password,
                           crypto::PasswordMode mode,
                           size_t length,
                           float entropy_bits,
                           bool use_ble,
                           bool vault_unlocked,
                           int battery_pct,
                           const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(use_ble ? "GEN [BLE]" : "GEN [USB]", battery_pct, false);

  d.setTextSize(1);
  d.setTextColor(g_t.accent, g_t.bg);
  d.setCursor(8, 30);
  d.printf("%s  LEN:%u", mode_label(mode), static_cast<unsigned>(length));

  d.setTextColor(entropy_bits >= 80.0f ? g_t.ok : g_t.warn, g_t.bg);
  d.setCursor(8, 46);
  d.printf("Entropy: ~%.0f bits", static_cast<double>(entropy_bits));

  d.fillRoundRect(6, 64, d.width() - 12, 82, 6, g_t.card);
  d.setTextColor(g_t.text, g_t.card);
  d.setTextSize(1);
  if (password != nullptr) {
    const size_t n = strlen(password);
    constexpr size_t kCols = 18;
    int y = 76;
    for (size_t i = 0; i < n && y < 136; i += kCols) {
      char line[kCols + 1] = {0};
      const size_t take = (n - i < kCols) ? (n - i) : kCols;
      memcpy(line, password + i, take);
      d.setCursor(12, y);
      d.print(line);
      y += 16;
    }
  }

  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(8, 154);
  d.print(use_ble ? "Hold A: BLE Type" : "Hold A: USB Type");
  d.setCursor(8, 168);
  d.print("Hold B: Length");
  d.setCursor(8, 182);
  d.print(vault_unlocked ? "PWR: Back (Save)" : "PWR: Back");

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(g_t.ok, g_t.bg);
    d.setCursor(8, 200);
    d.print(status_msg);
  }

  draw_footer("A:NEW", "B:MODE");
}

void draw_ble_passkey_screen(uint32_t passkey, bool needs_confirm, int battery_pct) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(needs_confirm ? "BLE CONFIRM" : "BLE PAIR", battery_pct, false);

  d.setTextSize(1);
  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(10, 40);
  if (needs_confirm) {
    d.print("Match this code on");
    d.setCursor(10, 54);
    d.print("your phone / PC:");
  } else {
    d.print("Enter this passkey");
    d.setCursor(10, 54);
    d.print("on your phone / PC:");
  }

  d.fillRoundRect(10, 82, d.width() - 20, 48, 6, g_t.card);
  d.drawRoundRect(10, 82, d.width() - 20, 48, 6, g_t.accent);
  d.setTextSize(3);
  d.setTextColor(g_t.ok, g_t.card);
  d.setCursor(16, 94);
  d.printf("%06lu", static_cast<unsigned long>(passkey));

  d.setTextSize(1);
  d.setTextColor(g_t.warn, g_t.bg);
  d.setCursor(10, 148);
  d.print("LESC + MITM active");
  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(10, 168);
  if (needs_confirm) {
    d.print("BtnB: YES (Match)");
    d.setCursor(10, 182);
    d.print("BtnA/PWR: NO");
    draw_footer("A:NO", "B:YES");
  } else {
    d.print("PWR: Cancel & Off");
    draw_footer("PAIRING", "PWR:OFF");
  }
}

void draw_notice(const char* title, const char* line1, const char* line2) {
  auto& d = M5.Display;
  d.fillScreen(g_t.bg);
  draw_header(title, -1, false);

  d.setTextSize(1);
  d.setTextColor(g_t.text, g_t.bg);
  d.setCursor(10, 82);
  if (line1 != nullptr) d.print(line1);

  d.setTextColor(g_t.muted, g_t.bg);
  d.setCursor(10, 108);
  if (line2 != nullptr) d.print(line2);

  draw_footer("A:BACK", "B:BACK");
}

} // namespace qvault::ui
