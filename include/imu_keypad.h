#ifndef QVAULT_IMU_KEYPAD_H
#define QVAULT_IMU_KEYPAD_H

#include <stdbool.h>
#include <stdint.h>

namespace qvault::keypad {

// 3x4 keypad cell key codes:
//   0..9   = digit '0'..'9'
//   -1     = Backspace (<-)
//   -2     = Submit / OK
constexpr int8_t kKeyBackspace = -1;
constexpr int8_t kKeyOk = -2;

class ImuKeypad {
 public:
  // Initialize layout (scrambled via hardware TRNG or fixed 1-9/0) and capture neutral tilt.
  void reset(bool scrambled);

  // Recapture the current tilt angle as center (cell 4 / row 1 col 1).
  void calibrate_center();

  // Poll BMI270 accelerometer (~50 Hz max). Returns true if hovered cell changed (needs redraw).
  bool update(uint32_t now_ms);

  // Current hovered cell index [0..11] (row-major, 3 cols x 4 rows).
  uint8_t hovered_cell() const { return hovered_; }

  // Press-freeze lookup: returns the cell hovered ~50ms ago so clicking BtnA
  // never jolts the selection onto a neighbor key.
  uint8_t stable_cell(uint32_t now_ms) const;

  // Returns key code for cell [0..11]: 0..9, kKeyBackspace, or kKeyOk.
  int8_t key_at(uint8_t cell) const;

  // Full 12-cell layout pointer for rendering.
  const int8_t* layout() const { return layout_; }

  bool is_scrambled() const { return scrambled_; }

 private:
  struct Sample {
    uint32_t ms = 0;
    uint8_t cell = 4;
  };

  void build_layout(bool scrambled);

  bool scrambled_ = true;
  bool calibrated_ = false;
  float base_ax_ = 0.0f;
  float base_ay_ = 0.0f;
  float filt_dx_ = 0.0f;
  float filt_dy_ = 0.0f;
  float cursor_col_ = 1.0f; // 0..2
  float cursor_row_ = 1.0f; // 0..3
  uint8_t hovered_ = 4;     // Center key (row 1, col 1)
  uint32_t last_poll_ms_ = 0;
  int8_t layout_[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, kKeyBackspace, 0, kKeyOk};
  Sample history_[6]{};
  uint8_t hist_idx_ = 0;
};

} // namespace qvault::keypad

#endif // QVAULT_IMU_KEYPAD_H
