#ifndef QVAULT_SOUND_FX_H
#define QVAULT_SOUND_FX_H

#include "app_settings.h"

namespace qvault::sound {

void begin();
void set_mode(settings::SoundMode mode);

// Constant-pitch tactile click for keypad presses (never leaks which digit was pressed).
void play_key_click();
void play_nav_tick();
void play_unlock_ok();
void play_lock();
void play_error();

} // namespace qvault::sound

#endif // QVAULT_SOUND_FX_H
