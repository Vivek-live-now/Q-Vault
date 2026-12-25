#ifndef QVAULT_UI_VIEWS_H
#define QVAULT_UI_VIEWS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto_core.h"

namespace qvault::ui {

void begin();

void draw_lock_screen(bool has_vault,
                      uint32_t failed_attempts,
                      uint32_t cooldown_sec,
                      int battery_pct);

void draw_generator_screen(const char* password,
                           crypto::PasswordMode mode,
                           size_t length,
                           float entropy_bits,
                           int battery_pct,
                           const char* status_msg);

void draw_notice(const char* title, const char* line1, const char* line2);

} // namespace qvault::ui

#endif // QVAULT_UI_VIEWS_H
