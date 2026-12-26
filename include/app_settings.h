#ifndef QVAULT_APP_SETTINGS_H
#define QVAULT_APP_SETTINGS_H

#include <stdbool.h>
#include <stdint.h>

namespace qvault::settings {

enum class ThemeId : uint8_t {
  Sakura = 0,
  Matcha = 1,
  Boba = 2,
  Cyber = 3,
  Retro = 4
};

enum class KeypadMode : uint8_t {
  ImuScrambled = 0,
  ImuFixed = 1,
  Classic = 2
};

enum class SoundMode : uint8_t {
  Soft = 0,
  Chime = 1,
  Mute = 2
};

enum class CpuMode : uint8_t {
  Eco80 = 0,
  Balanced160 = 1,
  Turbo240 = 2
};

struct ThemeColors {
  uint16_t bg;
  uint16_t card;
  uint16_t sel;
  uint16_t accent;
  uint16_t ok;
  uint16_t warn;
  uint16_t danger;
  uint16_t muted;
  uint16_t text;
};

struct AppSettings {
  ThemeId theme = ThemeId::Sakura;
  KeypadMode keypad = KeypadMode::ImuScrambled;
  SoundMode sound = SoundMode::Soft;
  CpuMode cpu = CpuMode::Eco80;
  uint8_t brightness_pct = 70; // 20, 45, 70, 95
  uint16_t auto_lock_sec = 60; // 30, 60, 120
  uint16_t sleep_sec = 60;     // 0 (off), 30, 60
};

// Load/save non-sensitive UI preferences on LittleFS (/settings.json).
bool load(AppSettings& out);
bool save(const AppSettings& s);

const ThemeColors& theme_colors(ThemeId id);
const char* theme_name(ThemeId id);
const char* keypad_name(KeypadMode mode);
const char* sound_name(SoundMode mode);
const char* cpu_name(CpuMode mode);
uint32_t cpu_mhz(CpuMode mode);

uint8_t brightness_to_raw(uint8_t pct);

void cycle_theme(AppSettings& s);
void cycle_keypad(AppSettings& s);
void cycle_sound(AppSettings& s);
void cycle_cpu(AppSettings& s);
void cycle_brightness(AppSettings& s);
void cycle_auto_lock(AppSettings& s);
void cycle_sleep(AppSettings& s);

} // namespace qvault::settings

#endif // QVAULT_APP_SETTINGS_H
