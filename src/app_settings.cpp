#include "app_settings.h"

#include <ArduinoJson.h>
#include <LittleFS.h>

#include "qvault_config.h"

namespace qvault::settings {

namespace {

constexpr uint16_t rgb565(uint8_t r, uint8_t g, uint8_t b) {
  return static_cast<uint16_t>(((r & 0xF8U) << 8) | ((g & 0xFCU) << 3) | (b >> 3));
}

constexpr ThemeColors kThemes[5] = {
    // Sakura (default): soft plum + blossom pink + mint
    {
        rgb565(0x1F, 0x0E, 0x1B), // bg
        rgb565(0x36, 0x19, 0x2F), // card
        rgb565(0x5E, 0x27, 0x50), // sel
        rgb565(0xFF, 0xB7, 0xD5), // accent
        rgb565(0xA8, 0xF0, 0xC6), // ok
        rgb565(0xFF, 0xD2, 0x8A), // warn
        rgb565(0xFF, 0x6B, 0x8A), // danger
        rgb565(0xC2, 0x9B, 0xB5), // muted
        rgb565(0xFF, 0xF5, 0xFA)  // text
    },
    // Matcha: soft forest + mint + cream
    {
        rgb565(0x0F, 0x1F, 0x18),
        rgb565(0x19, 0x33, 0x28),
        rgb565(0x25, 0x52, 0x3E),
        rgb565(0xA8, 0xE6, 0xA3),
        rgb565(0xD4, 0xF5, 0xB0),
        rgb565(0xF5, 0xD5, 0x8E),
        rgb565(0xF2, 0x84, 0x82),
        rgb565(0x8B, 0xB8, 0xA2),
        rgb565(0xF5, 0xFF, 0xF8)
    },
    // Boba: cozy cocoa + peach + honey
    {
        rgb565(0x1E, 0x16, 0x12),
        rgb565(0x33, 0x25, 0x1E),
        rgb565(0x52, 0x3B, 0x2F),
        rgb565(0xFF, 0xC3, 0x99),
        rgb565(0xC4, 0xE8, 0xB8),
        rgb565(0xFF, 0xE0, 0x8A),
        rgb565(0xF2, 0x84, 0x82),
        rgb565(0xB5, 0x98, 0x88),
        rgb565(0xFF, 0xF8, 0xF0)
    },
    // Cyber: dark slate + cyan + green
    {
        rgb565(0x00, 0x00, 0x00),
        rgb565(0x10, 0x18, 0x20),
        rgb565(0x00, 0x4A, 0x60),
        rgb565(0x00, 0xFF, 0xFF),
        rgb565(0x00, 0xFF, 0x00),
        rgb565(0xFF, 0xA5, 0x00),
        rgb565(0xFF, 0x20, 0x20),
        rgb565(0x80, 0x88, 0x90),
        rgb565(0xFF, 0xFF, 0xFF)
    },
    // Retro: phosphor green + amber
    {
        rgb565(0x07, 0x12, 0x07),
        rgb565(0x0E, 0x24, 0x0E),
        rgb565(0x18, 0x3E, 0x18),
        rgb565(0x7C, 0xFF, 0x6B),
        rgb565(0xB4, 0xFF, 0x9F),
        rgb565(0xFF, 0xD1, 0x66),
        rgb565(0xFF, 0x5C, 0x5C),
        rgb565(0x5A, 0x9E, 0x5A),
        rgb565(0xD8, 0xFF, 0xD1)
    }
};

} // namespace

bool load(AppSettings& out) {
  out = AppSettings{};
  if (!LittleFS.exists(QVAULT_PATH_SETTINGS)) {
    return false;
  }
  File f = LittleFS.open(QVAULT_PATH_SETTINGS, "r");
  if (!f) {
    return false;
  }
  JsonDocument doc;
  const DeserializationError err = deserializeJson(doc, f);
  f.close();
  if (err) {
    return false;
  }

  const uint8_t t = doc["theme"] | static_cast<uint8_t>(ThemeId::Sakura);
  if (t <= static_cast<uint8_t>(ThemeId::Retro)) out.theme = static_cast<ThemeId>(t);

  const uint8_t k = doc["keypad"] | static_cast<uint8_t>(KeypadMode::ImuScrambled);
  if (k <= static_cast<uint8_t>(KeypadMode::Classic)) out.keypad = static_cast<KeypadMode>(k);

  const uint8_t s = doc["sound"] | static_cast<uint8_t>(SoundMode::Soft);
  if (s <= static_cast<uint8_t>(SoundMode::Mute)) out.sound = static_cast<SoundMode>(s);

  const uint8_t c = doc["cpu"] | static_cast<uint8_t>(CpuMode::Eco80);
  if (c <= static_cast<uint8_t>(CpuMode::Turbo240)) out.cpu = static_cast<CpuMode>(c);

  const uint8_t b = doc["bright"] | 70;
  if (b == 20 || b == 45 || b == 70 || b == 95) out.brightness_pct = b;

  const uint16_t al = doc["autolock"] | 60;
  if (al == 30 || al == 60 || al == 120) out.auto_lock_sec = al;

  const uint16_t sl = doc["sleep"] | 60;
  if (sl == 0 || sl == 30 || sl == 60) out.sleep_sec = sl;

  return true;
}

bool save(const AppSettings& s) {
  JsonDocument doc;
  doc["theme"] = static_cast<uint8_t>(s.theme);
  doc["keypad"] = static_cast<uint8_t>(s.keypad);
  doc["sound"] = static_cast<uint8_t>(s.sound);
  doc["cpu"] = static_cast<uint8_t>(s.cpu);
  doc["bright"] = s.brightness_pct;
  doc["autolock"] = s.auto_lock_sec;
  doc["sleep"] = s.sleep_sec;

  File f = LittleFS.open(QVAULT_PATH_SETTINGS, "w");
  if (!f) {
    return false;
  }
  const size_t n = serializeJson(doc, f);
  f.flush();
  f.close();
  return n > 0;
}

const ThemeColors& theme_colors(ThemeId id) {
  const uint8_t idx = static_cast<uint8_t>(id);
  return kThemes[idx < 5 ? idx : 0];
}

const char* theme_name(ThemeId id) {
  switch (id) {
    case ThemeId::Sakura: return "Sakura";
    case ThemeId::Matcha: return "Matcha";
    case ThemeId::Boba:   return "Boba";
    case ThemeId::Cyber:  return "Cyber";
    case ThemeId::Retro:  return "Retro";
  }
  return "Sakura";
}

const char* keypad_name(KeypadMode mode) {
  switch (mode) {
    case KeypadMode::ImuScrambled: return "IMU Scramb";
    case KeypadMode::ImuFixed:     return "IMU Fixed";
    case KeypadMode::Classic:      return "Classic";
  }
  return "IMU Scramb";
}

const char* sound_name(SoundMode mode) {
  switch (mode) {
    case SoundMode::Soft:  return "Soft";
    case SoundMode::Chime: return "Chime";
    case SoundMode::Mute:  return "Mute";
  }
  return "Soft";
}

const char* cpu_name(CpuMode mode) {
  switch (mode) {
    case CpuMode::Eco80:       return "Eco 80M";
    case CpuMode::Balanced160: return "Bal 160M";
    case CpuMode::Turbo240:    return "Max 240M";
  }
  return "Eco 80M";
}

uint32_t cpu_mhz(CpuMode mode) {
  switch (mode) {
    case CpuMode::Eco80:       return 80U;
    case CpuMode::Balanced160: return 160U;
    case CpuMode::Turbo240:    return 240U;
  }
  return 80U;
}

uint8_t brightness_to_raw(uint8_t pct) {
  if (pct < 10) pct = 10;
  if (pct > 100) pct = 100;
  return static_cast<uint8_t>((static_cast<uint16_t>(pct) * 255U) / 100U);
}

void cycle_theme(AppSettings& s) {
  s.theme = static_cast<ThemeId>((static_cast<uint8_t>(s.theme) + 1) % 5);
}

void cycle_keypad(AppSettings& s) {
  s.keypad = static_cast<KeypadMode>((static_cast<uint8_t>(s.keypad) + 1) % 3);
}

void cycle_sound(AppSettings& s) {
  s.sound = static_cast<SoundMode>((static_cast<uint8_t>(s.sound) + 1) % 3);
}

void cycle_cpu(AppSettings& s) {
  s.cpu = static_cast<CpuMode>((static_cast<uint8_t>(s.cpu) + 1) % 3);
}

void cycle_brightness(AppSettings& s) {
  if (s.brightness_pct == 20) s.brightness_pct = 45;
  else if (s.brightness_pct == 45) s.brightness_pct = 70;
  else if (s.brightness_pct == 70) s.brightness_pct = 95;
  else s.brightness_pct = 20;
}

void cycle_auto_lock(AppSettings& s) {
  if (s.auto_lock_sec == 30) s.auto_lock_sec = 60;
  else if (s.auto_lock_sec == 60) s.auto_lock_sec = 120;
  else s.auto_lock_sec = 30;
}

void cycle_sleep(AppSettings& s) {
  if (s.sleep_sec == 0) s.sleep_sec = 30;
  else if (s.sleep_sec == 30) s.sleep_sec = 60;
  else s.sleep_sec = 0;
}

} // namespace qvault::settings
