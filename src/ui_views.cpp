#include "ui_views.h"

#include <M5Unified.h>
#include <stdio.h>
#include <string.h>

#include "qvault_config.h"

namespace qvault::ui {

namespace {

constexpr uint16_t kBg = TFT_BLACK;
constexpr uint16_t kCard = 0x10A2;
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
    snprintf(right, sizeof(right), locked_badge ? "LCK" : "AIR");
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

} // namespace

void begin() {
  M5.Display.setRotation(0); // Portrait 135x240 on M5StickS3
  M5.Display.setBrightness(96);
  M5.Display.fillScreen(kBg);
}

void draw_lock_screen(bool has_vault,
                      uint32_t failed_attempts,
                      uint32_t cooldown_sec,
                      int battery_pct) {
  auto& d = M5.Display;
  d.fillScreen(kBg);
  draw_header("Q-VAULT", battery_pct, true);

  d.setTextSize(2);
  d.setTextColor(kText, kBg);
  d.setCursor(16, 46);
  d.print("LOCKED");

  d.setTextSize(1);
  d.setTextColor(kOk, kBg);
  d.setCursor(10, 74);
  d.print("AIR-GAP: RADIO OFF");

  d.setTextColor(kMuted, kBg);
  d.setCursor(10, 96);
  d.print(has_vault ? "Vault: Present" : "Vault: Not created");

  d.setCursor(10, 114);
  d.printf("FW: v%s", QVAULT_FW_VERSION);

  if (failed_attempts > 0) {
    d.setTextColor(kDanger, kBg);
    d.setCursor(10, 138);
    d.printf("Failed: %lu/%u",
             static_cast<unsigned long>(failed_attempts),
             static_cast<unsigned>(QVAULT_MAX_FAILED_TRIES));
  }

  if (cooldown_sec > 0) {
    d.setTextColor(kWarn, kBg);
    d.setCursor(10, 156);
    d.printf("Wait: %lu s", static_cast<unsigned long>(cooldown_sec));
  } else {
    d.setTextColor(kAccent, kBg);
    d.setCursor(10, 156);
    d.print("BtnA: Pass Gen");
    d.setCursor(10, 174);
    d.print("BtnB: Vault Info");
  }

  draw_footer("A:GEN", "B:INFO");
}

void draw_generator_screen(const char* password,
                           crypto::PasswordMode mode,
                           size_t length,
                           float entropy_bits,
                           int battery_pct,
                           const char* status_msg) {
  auto& d = M5.Display;
  d.fillScreen(kBg);
  draw_header("PASS GEN", battery_pct, false);

  d.setTextSize(1);
  d.setTextColor(kAccent, kBg);
  d.setCursor(8, 32);
  d.printf("%s  LEN:%u", mode_label(mode), static_cast<unsigned>(length));

  d.setTextColor(entropy_bits >= 80.0f ? kOk : kWarn, kBg);
  d.setCursor(8, 48);
  d.printf("Entropy: ~%.0f bits", static_cast<double>(entropy_bits));

  // Password display card (wrapped cleanly at 16 chars per line).
  d.fillRoundRect(6, 66, d.width() - 12, 92, 6, kCard);
  d.setTextColor(kText, kCard);
  d.setTextSize(1);
  if (password != nullptr) {
    const size_t n = strlen(password);
    constexpr size_t kCols = 18;
    int y = 78;
    for (size_t i = 0; i < n && y < 148; i += kCols) {
      char line[kCols + 1] = {0};
      const size_t take = (n - i < kCols) ? (n - i) : kCols;
      memcpy(line, password + i, take);
      d.setCursor(12, y);
      d.print(line);
      y += 16;
    }
  }

  d.setTextColor(kMuted, kBg);
  d.setCursor(8, 168);
  d.print("Hold A: USB Type");
  d.setCursor(8, 182);
  d.print("Hold B: Length");

  if (status_msg != nullptr && status_msg[0] != '\0') {
    d.setTextColor(kOk, kBg);
    d.setCursor(8, 198);
    d.print(status_msg);
  }

  draw_footer("A:NEW", "B:MODE");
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
