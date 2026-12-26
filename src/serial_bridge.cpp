#include "serial_bridge.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <mbedtls/base64.h>
#include <string.h>
#include <vector>

#include "crypto_core.h"
#include "qvault_config.h"

namespace qvault::serial {

namespace {

constexpr size_t kMaxLineLen = 48U * 1024U; // Fits base64-encoded max .qvault blob

void safe_copy(char* dst, size_t dst_size, const char* src) {
  if (dst_size == 0) return;
  if (src == nullptr) {
    dst[0] = '\0';
    return;
  }
  strncpy(dst, src, dst_size - 1);
  dst[dst_size - 1] = '\0';
}

void zeroize_string(std::string& s) {
  if (!s.empty()) {
    crypto::zeroize(&s[0], s.size());
    s.clear();
  }
}

void send_json(const JsonDocument& doc) {
  serializeJson(doc, Serial);
  Serial.print('\n');
}

} // namespace

void SerialBridge::begin(unsigned long baud) {
  Serial.begin(baud);
  rx_buf_.reserve(256);
}

void SerialBridge::send_error(const char* code) {
  JsonDocument resp;
  resp["ok"] = false;
  resp["err"] = code;
  send_json(resp);
}

bool SerialBridge::poll(vault::VaultStore& vault, bool hid_ready, ble::BleHid* ble) {
  bool state_changed = false;
  while (Serial.available() > 0) {
    const int raw = Serial.read();
    if (raw < 0) break;
    const char c = static_cast<char>(raw);
    if (c == '\r') continue;
    if (c == '\n') {
      if (overflow_) {
        overflow_ = false;
        zeroize_string(rx_buf_);
        send_error("too_large");
      } else if (!rx_buf_.empty()) {
        if (handle_line(vault, hid_ready, ble)) {
          state_changed = true;
        }
        zeroize_string(rx_buf_);
      }
      continue;
    }
    if (overflow_) continue;
    if (rx_buf_.size() >= kMaxLineLen) {
      overflow_ = true;
      zeroize_string(rx_buf_);
      continue;
    }
    rx_buf_.push_back(c);
  }
  return state_changed;
}

bool SerialBridge::handle_line(vault::VaultStore& vault, bool hid_ready, ble::BleHid* ble) {
  JsonDocument req;
  if (deserializeJson(req, rx_buf_)) {
    send_error("bad_json");
    return false;
  }
  const char* cmd = req["cmd"] | "";

  if (strcmp(cmd, "info") == 0) {
    JsonDocument resp;
    resp["ok"] = true;
    resp["fw"] = QVAULT_FW_VERSION;
    resp["fmt"] = QVAULT_FORMAT_VERSION;
    resp["exists"] = vault.exists();
    resp["unlocked"] = vault.is_unlocked();
    resp["failed"] = vault.failed_attempts();
    resp["kdf_iter"] = QVAULT_KDF_ITERATIONS;
    resp["last_unlock_ms"] = vault.last_unlock_ms();
    resp["hid"] = hid_ready;
    if (ble != nullptr) {
      const auto st = ble->status();
      resp["ble_status"] = (st == ble::BleStatus::Off) ? "off" :
                           (st == ble::BleStatus::Advertising) ? "adv" :
                           (st == ble::BleStatus::ConnectedPairing) ? "pair" : "ready";
      resp["ble_bonds"] = ble->bond_count();
      resp["ble_bonded"] = ble->last_bonded();
      resp["ble_enc"] = ble->last_encrypted();
      resp["ble_auth"] = ble->last_authenticated();
      resp["ble_conn_n"] = ble->connect_count();
      resp["ble_auth_fail_n"] = ble->auth_fail_count();
    }
    if (vault.is_unlocked()) {
      resp["entries"] = vault.entry_count();
      resp["seq"] = vault.seq();
    }
    send_json(resp);
    return false;
  }

  if (strcmp(cmd, "export") == 0) {
    std::vector<uint8_t> blob;
    if (!vault.export_encrypted(blob)) {
      send_error("no_vault");
      return false;
    }
    size_t b64_len = 0;
    mbedtls_base64_encode(nullptr, 0, &b64_len, blob.data(), blob.size());
    std::vector<uint8_t> b64(b64_len + 1, 0);
    size_t out_len = 0;
    if (mbedtls_base64_encode(b64.data(), b64.size(), &out_len, blob.data(), blob.size()) != 0) {
      send_error("encode_fail");
      return false;
    }
    Serial.print("{\"ok\":true,\"size\":");
    Serial.print(blob.size());
    Serial.print(",\"data\":\"");
    Serial.write(b64.data(), out_len);
    Serial.print("\"}\n");
    return false;
  }

  if (strcmp(cmd, "import") == 0) {
    const char* b64_str = req["data"] | "";
    const size_t b64_len = strlen(b64_str);
    if (b64_len == 0) {
      send_error("missing_data");
      return false;
    }
    size_t raw_cap = 0;
    (void)mbedtls_base64_decode(
        nullptr, 0, &raw_cap,
        reinterpret_cast<const unsigned char*>(b64_str), b64_len);
    if (raw_cap == 0 || raw_cap > 40000U) {
      send_error("bad_size");
      return false;
    }
    std::vector<uint8_t> raw(raw_cap, 0);
    size_t raw_len = 0;
    if (mbedtls_base64_decode(
            raw.data(), raw.size(), &raw_len,
            reinterpret_cast<const unsigned char*>(b64_str), b64_len) != 0) {
      send_error("bad_base64");
      return false;
    }
    if (!vault.import_encrypted(raw.data(), raw_len)) {
      send_error("bad_vault");
      return false;
    }
    JsonDocument resp;
    resp["ok"] = true;
    resp["imported"] = raw_len;
    send_json(resp);
    return true;
  }

  // Remaining commands require an unlocked vault (physical user authorization).
  if (!vault.is_unlocked()) {
    send_error("locked");
    return false;
  }

  if (strcmp(cmd, "lock") == 0) {
    vault.lock();
    JsonDocument resp;
    resp["ok"] = true;
    send_json(resp);
    return true;
  }

  if (strcmp(cmd, "ble_clear_bonds") == 0) {
    if (ble == nullptr) {
      send_error("no_ble");
      return false;
    }
    ble->clear_bonds();
    JsonDocument resp;
    resp["ok"] = true;
    resp["ble_bonds"] = ble->bond_count();
    send_json(resp);
    return true;
  }

  if (strcmp(cmd, "list") == 0) {
    // Intentionally omits passwords ("p") and notes ("n") over serial.
    JsonDocument resp;
    resp["ok"] = true;
    JsonArray arr = resp["entries"].to<JsonArray>();
    const auto& entries = vault.entries();
    for (size_t i = 0; i < entries.size(); ++i) {
      JsonObject obj = arr.add<JsonObject>();
      obj["i"] = i;
      obj["l"] = entries[i].label;
      obj["u"] = entries[i].username;
    }
    send_json(resp);
    return false;
  }

  if (strcmp(cmd, "add") == 0) {
    vault::VaultEntry entry{};
    safe_copy(entry.label, sizeof(entry.label), req["l"] | "");
    safe_copy(entry.username, sizeof(entry.username), req["u"] | "");
    safe_copy(entry.password, sizeof(entry.password), req["p"] | "");
    safe_copy(entry.notes, sizeof(entry.notes), req["n"] | "");
    if (entry.label[0] == '\0' || entry.password[0] == '\0') {
      entry.clear();
      send_error("missing_fields");
      return false;
    }
    const bool ok = vault.add_entry(entry);
    entry.clear();
    if (!ok) {
      send_error("save_failed");
      return false;
    }
    JsonDocument resp;
    resp["ok"] = true;
    resp["entries"] = vault.entry_count();
    send_json(resp);
    return true;
  }

  if (strcmp(cmd, "del") == 0) {
    if (!req["i"].is<size_t>()) {
      send_error("missing_index");
      return false;
    }
    const size_t idx = req["i"].as<size_t>();
    if (!vault.delete_entry(idx)) {
      send_error("bad_index");
      return false;
    }
    JsonDocument resp;
    resp["ok"] = true;
    resp["entries"] = vault.entry_count();
    send_json(resp);
    return true;
  }

  send_error("unknown_cmd");
  return false;
}

} // namespace qvault::serial
