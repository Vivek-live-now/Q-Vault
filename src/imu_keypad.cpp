#include "imu_keypad.h"

#include <M5Unified.h>
#include <math.h>

#include "crypto_core.h"

namespace qvault::keypad {

namespace {

constexpr uint32_t kPollIntervalMs = 20U;
constexpr float kEmaAlpha = 0.28f;
constexpr float kFullTiltG = 0.36f;   // +/- g deflection to reach edge columns/rows
constexpr float kHysteresis = 0.16f;  // Hysteresis in cell units to prevent jitter
constexpr uint32_t kFreezeLookbackMs = 55U;

constexpr uint8_t kDigitSlots[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 10};

float clampf(float v, float lo, float hi) {
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

} // namespace

void ImuKeypad::build_layout(bool scrambled) {
  int8_t digits[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0};
  if (scrambled) {
    // Hardware TRNG Fisher-Yates shuffle eliminates click-count & tilt-pattern side channels.
    for (int i = 9; i > 0; --i) {
      const uint32_t j = crypto::random_uniform(static_cast<uint32_t>(i + 1));
      const int8_t tmp = digits[i];
      digits[i] = digits[j];
      digits[j] = tmp;
    }
  }
  for (int i = 0; i < 10; ++i) {
    layout_[kDigitSlots[i]] = digits[i];
  }
  layout_[9] = kKeyBackspace;
  layout_[11] = kKeyOk;
}

void ImuKeypad::reset(bool scrambled) {
  scrambled_ = scrambled;
  build_layout(scrambled);
  hovered_ = 4;
  cursor_col_ = 1.0f;
  cursor_row_ = 1.0f;
  filt_dx_ = 0.0f;
  filt_dy_ = 0.0f;
  last_poll_ms_ = 0;
  calibrated_ = false;
  calibrate_center();

  const uint32_t now = millis();
  for (auto& s : history_) {
    s.ms = now;
    s.cell = hovered_;
  }
  hist_idx_ = 0;
}

void ImuKeypad::calibrate_center() {
  float ax = 0.0f, ay = 0.0f, az = 0.0f;
  if (M5.Imu.getAccel(&ax, &ay, &az)) {
    base_ax_ = ax;
    base_ay_ = ay;
    calibrated_ = true;
  } else {
    base_ax_ = 0.0f;
    base_ay_ = 0.0f;
  }
  filt_dx_ = 0.0f;
  filt_dy_ = 0.0f;
  cursor_col_ = 1.0f;
  cursor_row_ = 1.0f;
  hovered_ = 4;
}

bool ImuKeypad::update(uint32_t now_ms) {
  if ((now_ms - last_poll_ms_) < kPollIntervalMs) {
    return false;
  }
  last_poll_ms_ = now_ms;

  float ax = 0.0f, ay = 0.0f, az = 0.0f;
  if (!M5.Imu.getAccel(&ax, &ay, &az)) {
    return false;
  }
  if (!calibrated_) {
    base_ax_ = ax;
    base_ay_ = ay;
    calibrated_ = true;
  }

  // On M5StickS3 portrait orientation: tilt right shifts X, tilt down shifts Y.
  const float raw_dx = -(ax - base_ax_);
  const float raw_dy = (ay - base_ay_);

  filt_dx_ += kEmaAlpha * (raw_dx - filt_dx_);
  filt_dy_ += kEmaAlpha * (raw_dy - filt_dy_);

  const float target_col = clampf(1.0f + (filt_dx_ / kFullTiltG) * 1.15f, -0.1f, 2.1f);
  const float target_row = clampf(1.0f + (filt_dy_ / kFullTiltG) * 1.65f, -0.1f, 3.1f);

  cursor_col_ = target_col;
  cursor_row_ = target_row;

  int col = static_cast<int>(hovered_ % 3);
  int row = static_cast<int>(hovered_ / 3);

  // Hysteresis prevents jitter along cell edges.
  if (target_col > static_cast<float>(col) + 0.5f + kHysteresis && col < 2) {
    ++col;
  } else if (target_col < static_cast<float>(col) - 0.5f - kHysteresis && col > 0) {
    --col;
  }

  if (target_row > static_cast<float>(row) + 0.5f + kHysteresis && row < 3) {
    ++row;
  } else if (target_row < static_cast<float>(row) - 0.5f - kHysteresis && row > 0) {
    --row;
  }

  const uint8_t next_cell = static_cast<uint8_t>(row * 3 + col);

  hist_idx_ = static_cast<uint8_t>((hist_idx_ + 1) % 6);
  history_[hist_idx_].ms = now_ms;
  history_[hist_idx_].cell = hovered_;

  if (next_cell != hovered_) {
    hovered_ = next_cell;
    return true;
  }
  return false;
}

uint8_t ImuKeypad::stable_cell(uint32_t now_ms) const {
  // Pick the most recent sample older than kFreezeLookbackMs to absorb button-press jolt.
  uint8_t best = hovered_;
  uint32_t best_age = 0xFFFFFFFFU;
  for (const auto& s : history_) {
    const uint32_t age = now_ms - s.ms;
    if (age >= kFreezeLookbackMs && age < best_age) {
      best_age = age;
      best = s.cell;
    }
  }
  return best;
}

int8_t ImuKeypad::key_at(uint8_t cell) const {
  return (cell < 12) ? layout_[cell] : kKeyOk;
}

} // namespace qvault::keypad
