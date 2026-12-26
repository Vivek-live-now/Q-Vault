#ifndef QVAULT_UI_VIEWS_H
#define QVAULT_UI_VIEWS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "app_settings.h"
#include "ble_hid.h"
#include "crypto_core.h"
#include "imu_keypad.h"
#include "vault_store.h"

namespace qvault::ui {

void begin();
void set_theme(settings::ThemeId id);
void set_brightness_pct(uint8_t pct);

void draw_lock_screen(bool has_vault,
                      uint32_t failed_attempts,
                      uint32_t cooldown_sec,
                      int battery_pct,
                      const char* status_msg = nullptr);

void draw_pin_screen(const char* title,
                     const char* subtitle,
                     size_t filled_len,
                     size_t total_len,
                     uint8_t current_digit,
                     int battery_pct,
                     const char* status_msg = nullptr);

void draw_imu_pin_screen(const char* title,
                         const int8_t* layout,
                         uint8_t hovered_cell,
                         bool scrambled,
                         size_t filled_len,
                         size_t total_len,
                         int battery_pct,
                         const char* status_msg = nullptr);

void draw_settings_screen(const settings::AppSettings& s,
                          size_t selected,
                          int battery_pct,
                          const char* status_msg = nullptr);

void draw_home_menu(size_t selected,
                    size_t entry_count,
                    bool usb_ready,
                    bool use_ble,
                    ble::BleStatus ble_status,
                    bool has_saved_gen,
                    int battery_pct,
                    const char* status_msg = nullptr);

void draw_entry_list(const std::vector<vault::VaultEntry>& entries,
                     size_t selected,
                     bool use_ble,
                     int battery_pct);

void draw_entry_detail(const vault::VaultEntry& entry,
                       size_t action_idx,
                       bool reveal_password,
                       bool confirm_delete,
                       bool use_ble,
                       int battery_pct,
                       const char* status_msg);

void draw_generator_screen(const char* password,
                           crypto::PasswordMode mode,
                           size_t length,
                           float entropy_bits,
                           bool use_ble,
                           bool vault_unlocked,
                           int battery_pct,
                           const char* status_msg);

void draw_ble_passkey_screen(uint32_t passkey, bool needs_confirm, int battery_pct);

void draw_notice(const char* title, const char* line1, const char* line2);

} // namespace qvault::ui

#endif // QVAULT_UI_VIEWS_H
