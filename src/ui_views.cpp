#include "ui_views.h"

#include <M5Unified.h>
#include <stdio.h>
#include <string.h>

#include "qvault_config.h"

namespace qvault::ui {

namespace {

constexpr uint16_t kBg = TFT_BLACK;
constexpr uint16_t kCard = 0x10A2;
constexpr uint16_t kSel = 0x0250;
constexpr uint16_t kAccent = 0x07FF; // Cyan
constexpr uint16_t kOk = 0x07E0;     // Green
constexpr uint16_t kWarn = 0xFD20;   // Amber
constexpr uint16_t kDanger = 0xF800; // Red
constexpr uint16_t kMuted = 0x8410;  // Gray
constexpr uint16_t kText = TFT_WHITE;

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

void draw_header(const char* title, int battery_pct, bool locked_badge) {
  auto& d = M5.Display;
  d.fillRect(0, 0, d.width(), 24, kCard);
  d.setTextColor(kAccent, kCard);
  d.setTextSize(1);
  d.setCursor(6, 8);
  d.print(title);

  char right[16] = {0};
  if (battery_pct >= 0) {
    snprintf(right, sizeof(right), "%d%%", battery_pct);
  } else {
    snprintf(right, sizeof(right), locked_badge ? "LCK" : "OK");
  }
  d.setTextColor(locked_badge ? kWarn : kOk, kCard);
  d.setCursor(d.width() - 32, 8);
  d.print(right);
}

void draw_footer(const char* left, const char* right) {
  auto& d = M5.Display;
  const int y = d.height() - 20;
  d.fillRect(0, y, d.width(), 20, kCard);
  d.setTextSize(1);
  d.setTextColor(kMuted, kCard);
  d.setCursor(5, y + 6);
  d.print(left);
  d.setCursor(d.width() / 2 + 2, y + 6);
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
  M5.Display.setBrightness(96);
  M5.Display.fillScreen(kBg);
}

void draw_lock_screen(bool has_vault,
                      uint32_t failed_attempts,
                      uint32_t cooldown_sec,
                      int battery_pct,
                      const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(kBg);
  draw_header("Q-VAULT", battery_pct, true);

  d.setTextSize(2);
  d.setTextColor(kText, kBg);
  d.setCursor(16, 42);
  d.print("LOCKED");

  d.setTextSize(1);
  d.setTextColor(kOk, kBg);
  d.setCursor(10, 68);
  d.print("AIR-GAP: RADIO OFF");

  d.setTextColor(kMuted, kBg);
  d.setCursor(10, 88);
  d.print(has_vault ? "Vault: Present" : "Vault: Not created");

  d.setCursor(10, 104);
  d.printf("FW: v%s", QVAULT_FW_VERSION);

  if (failed_attempts > 0) {
    d.setTextColor(kDanger, kBg);
    d.setCursor(10, 126);
    d.printf("Failed: %lu/%u",
             static_cast<unsigned long>(failed_attempts),
             static_cast<unsigned>(QVAULT_MAX_FAILED_TRIES));
  }

  if (cooldown_sec > 0) {
    d.setTextColor(kWarn, kBg);
    d.setCursor(10, 146);
    d.printf("Wait: %lu s", static_cast<unsigned long>(cooldown_sec));
  } else {
    d.setTextColor(kAccent, kBg);
    d.setCursor(10, 146);
    d.print(has_vault ? "BtnA: Unlock PIN" : "BtnA: Create Vault");
    d.setCursor(10, 164);
    d.print("BtnB: Pass Gen");
  }

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(kWarn, kBg);
    d.setCursor(10, 190);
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
  d.fillScreen(kBg);
  draw_header(title, battery_pct, true);

  d.setTextSize(1);
  d.setTextColor(kMuted, kBg);
  d.setCursor(10, 34);
  if (subtitle != nullptr) d.print(subtitle);

  const int slot_w = 17;
  const int gap = 4;
  const int total_w = static_cast<int>(total_len) * slot_w + static_cast<int>(total_len - 1) * gap;
  const int start_x = (d.width() - total_w) / 2;
  const int slot_y = 66;

  for (size_t i = 0; i < total_len; ++i) {
    const int x = start_x + static_cast<int>(i) * (slot_w + gap);
    const bool is_active = (i == filled_len);
    const uint16_t border = is_active ? kAccent : (i < filled_len ? kOk : kMuted);
    d.fillRoundRect(x, slot_y, slot_w, 30, 3, kCard);
    d.drawRoundRect(x, slot_y, slot_w, 30, 3, border);

    d.setTextSize(2);
    if (i < filled_len) {
      d.setTextColor(kOk, kCard);
      d.setCursor(x + 3, slot_y + 7);
      d.print("*");
    } else if (is_active) {
      d.setTextColor(kText, kCard);
      d.setCursor(x + 3, slot_y + 7);
      d.printf("%u", static_cast<unsigned>(current_digit));
    }
  }

  d.setTextSize(1);
  d.setTextColor(kMuted, kBg);
  d.setCursor(10, 118);
  d.print("A: +1   Hold A: -1");
  d.setCursor(10, 134);
  d.print("B: Next Hold B: Back");
  d.setCursor(10, 150);
  d.print("PWR: Cancel");

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(kWarn, kBg);
    d.setCursor(10, 180);
    d.print(status_msg);
  }

  draw_footer("A:DIGIT", "B:OK");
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
  d.fillScreen(kBg);
  draw_header(use_ble ? "HOME [BLE]" : "HOME [USB]", battery_pct, false);

  char vault_label[24] = {0};
  snprintf(vault_label, sizeof(vault_label), "Vault (%u)", static_cast<unsigned>(entry_count));

  char ble_label[24] = {0};
  snprintf(ble_label, sizeof(ble_label), "BLE: %s", ble_status_label(ble_status));

  char out_label[24] = {0};
  snprintf(out_label, sizeof(out_label), "Type via: %s", use_ble ? "BLE" : "USB");

  const char* items[7] = {
      vault_label,
      "Pass Gen",
      ble_label,
      out_label,
      "Change PIN",
      "Lock Now",
      "Save Last Gen"};
  const size_t count = has_saved_gen ? 7 : 6;

  int y = 30;
  d.setTextSize(1);
  for (size_t i = 0; i < count; ++i) {
    const bool active = (i == selected);
    const uint16_t bg = active ? kSel : kCard;
    d.fillRoundRect(6, y, d.width() - 12, 21, 4, bg);
    if (active) {
      d.drawRoundRect(6, y, d.width() - 12, 21, 4, kAccent);
    }
    d.setTextColor(active ? kText : kMuted, bg);
    d.setCursor(14, y + 7);
    d.print(items[i]);
    y += 23;
  }

  d.setTextColor(usb_ready ? kOk : kWarn, kBg);
  d.setCursor(8, 194);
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
  d.fillScreen(kBg);
  draw_header(use_ble ? "ENTRIES [BLE]" : "ENTRIES [USB]", battery_pct, false);

  if (entries.empty()) {
    d.setTextSize(1);
    d.setTextColor(kMuted, kBg);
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
  int y = 32;
  for (size_t i = start; i < entries.size() && i < start + kMaxVisible; ++i) {
    const bool active = (i == selected);
    const uint16_t bg = active ? kSel : kCard;
    d.fillRoundRect(6, y, d.width() - 12, 24, 4, bg);
    if (active) {
      d.drawRoundRect(6, y, d.width() - 12, 24, 4, kAccent);
    }
    print_clipped(12, y + 8, entries[i].label, 18, active ? kText : kMuted, bg);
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
  d.fillScreen(kBg);
  draw_header(use_ble ? "ENTRY [BLE]" : "ENTRY [USB]", battery_pct, false);

  d.setTextSize(1);
  print_clipped(8, 30, entry.label, 19, kAccent, kBg);
  print_clipped(8, 44, entry.username, 19, kMuted, kBg);

  d.fillRoundRect(6, 60, d.width() - 12, 34, 4, kCard);
  if (reveal_password) {
    print_clipped(12, 72, entry.password, 18, kOk, kCard);
  } else {
    char masked[24] = {0};
    snprintf(masked, sizeof(masked), "******** (%u)", static_cast<unsigned>(strlen(entry.password)));
    d.setTextColor(kText, kCard);
    d.setCursor(12, 72);
    d.print(masked);
  }

  const char* actions[5] = {
      "Type Pass",
      "Type User",
      "User+Tab+Pass",
      reveal_password ? "Hide Pass" : "Reveal Pass",
      confirm_delete ? "CONFIRM DEL?" : "Delete Entry"};

  int y = 102;
  for (size_t i = 0; i < 5; ++i) {
    const bool active = (i == action_idx);
    const uint16_t bg = active ? (i == 4 && confirm_delete ? kDanger : kSel) : kCard;
    d.fillRoundRect(8, y, d.width() - 16, 18, 3, bg);
    d.setTextColor(active ? kText : kMuted, bg);
    d.setCursor(14, y + 5);
    d.print(actions[i]);
    y += 20;
  }

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(kOk, kBg);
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
  d.fillScreen(kBg);
  draw_header(use_ble ? "GEN [BLE]" : "GEN [USB]", battery_pct, false);

  d.setTextSize(1);
  d.setTextColor(kAccent, kBg);
  d.setCursor(8, 32);
  d.printf("%s  LEN:%u", mode_label(mode), static_cast<unsigned>(length));

  d.setTextColor(entropy_bits >= 80.0f ? kOk : kWarn, kBg);
  d.setCursor(8, 48);
  d.printf("Entropy: ~%.0f bits", static_cast<double>(entropy_bits));

  d.fillRoundRect(6, 66, d.width() - 12, 82, 6, kCard);
  d.setTextColor(kText, kCard);
  d.setTextSize(1);
  if (password != nullptr) {
    const size_t n = strlen(password);
    constexpr size_t kCols = 18;
    int y = 78;
    for (size_t i = 0; i < n && y < 138; i += kCols) {
      char line[kCols + 1] = {0};
      const size_t take = (n - i < kCols) ? (n - i) : kCols;
      memcpy(line, password + i, take);
      d.setCursor(12, y);
      d.print(line);
      y += 16;
    }
  }

  d.setTextColor(kMuted, kBg);
  d.setCursor(8, 156);
  d.print(use_ble ? "Hold A: BLE Type" : "Hold A: USB Type");
  d.setCursor(8, 170);
  d.print("Hold B: Length");
  d.setCursor(8, 184);
  d.print(vault_unlocked ? "PWR: Back (Save)" : "PWR: Back");

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(kOk, kBg);
    d.setCursor(8, 200);
    d.print(status_msg);
  }

  draw_footer("A:NEW", "B:MODE");
}

void draw_ble_passkey_screen(uint32_t passkey, bool needs_confirm, int battery_pct) {
  auto& d = M5.Display;
  d.fillScreen(kBg);
  draw_header(needs_confirm ? "BLE CONFIRM" : "BLE PAIR", battery_pct, false);

  d.setTextSize(1);
  d.setTextColor(kMuted, kBg);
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

  d.fillRoundRect(10, 82, d.width() - 20, 48, 6, kCard);
  d.drawRoundRect(10, 82, d.width() - 20, 48, 6, kAccent);
  d.setTextSize(3);
  d.setTextColor(kOk, kCard);
  d.setCursor(16, 94);
  d.printf("%06lu", static_cast<unsigned long>(passkey));

  d.setTextSize(1);
  d.setTextColor(kWarn, kBg);
  d.setCursor(10, 148);
  d.print("LESC + MITM active");
  d.setTextColor(kMuted, kBg);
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
  d.fillScreen(kBg);
  draw_header(title, -1, false);

  d.setTextSize(1);
  d.setTextColor(kText, kBg);
  d.setCursor(10, 82);
  if (line1 != nullptr) d.print(line1);

  d.setTextColor(kMuted, kBg);
  d.setCursor(10, 108);
  if (line2 != nullptr) d.print(line2);

  draw_footer("A:BACK", "B:BACK");
}

} // namespace qvault::ui
