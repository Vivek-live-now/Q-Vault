#include "sound_fx.h"

#include <M5Unified.h>

namespace qvault::sound {

namespace {

settings::SoundMode g_mode = settings::SoundMode::Soft;

void apply_volume() {
  switch (g_mode) {
    case settings::SoundMode::Soft:
      M5.Speaker.setVolume(48);
      break;
    case settings::SoundMode::Chime:
      M5.Speaker.setVolume(88);
      break;
    case settings::SoundMode::Mute:
      M5.Speaker.setVolume(0);
      break;
  }
}

} // namespace

void begin() {
  apply_volume();
}

void set_mode(settings::SoundMode mode) {
  g_mode = mode;
  apply_volume();
}

void play_key_click() {
  if (g_mode == settings::SoundMode::Mute) return;
  // Identical frequency & duration on every digit to prevent acoustic side-channel leaks.
  M5.Speaker.tone(1180, 18);
}

void play_nav_tick() {
  if (g_mode == settings::SoundMode::Mute) return;
  M5.Speaker.tone(g_mode == settings::SoundMode::Chime ? 1480 : 980, 12);
}

void play_unlock_ok() {
  if (g_mode == settings::SoundMode::Mute) return;
  M5.Speaker.tone(880, 45);
  delay(50);
  M5.Speaker.tone(1320, 60);
}

void play_lock() {
  if (g_mode == settings::SoundMode::Mute) return;
  M5.Speaker.tone(740, 45);
}

void play_error() {
  if (g_mode == settings::SoundMode::Mute) return;
  M5.Speaker.tone(320, 90);
}

} // namespace qvault::sound
