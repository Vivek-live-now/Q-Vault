#include "ble_hid.h"

#include <Arduino.h>
#include <string.h>

#include "qvault_config.h"

#if QVAULT_ENABLE_BLE
#include <NimBLEDevice.h>
#include <NimBLEHIDDevice.h>
#include <NimBLEServer.h>
#include <esp_system.h>
#endif

namespace qvault::ble {

#if QVAULT_ENABLE_BLE

namespace {

constexpr uint8_t kModLeftShift = 0x02;
constexpr uint8_t kKeyEnter = 0x28;
constexpr uint8_t kKeyTab = 0x2B;
constexpr uint8_t kReportIdKeyboard = 1;
constexpr uint32_t kConfirmTimeoutMs = 30000U;

// Standard BLE HID keyboard report map (Report ID 1, 8-byte input report).
const uint8_t kHidReportMap[] = {
    0x05, 0x01, // USAGE_PAGE (Generic Desktop)
    0x09, 0x06, // USAGE (Keyboard)
    0xA1, 0x01, // COLLECTION (Application)
    0x85, kReportIdKeyboard, // REPORT_ID (1)
    0x05, 0x07, //   USAGE_PAGE (Keyboard/Keypad)
    0x19, 0xE0, //   USAGE_MINIMUM (Left Control)
    0x29, 0xE7, //   USAGE_MAXIMUM (Right GUI)
    0x15, 0x00, //   LOGICAL_MINIMUM (0)
    0x25, 0x01, //   LOGICAL_MAXIMUM (1)
    0x75, 0x01, //   REPORT_SIZE (1)
    0x95, 0x08, //   REPORT_COUNT (8)
    0x81, 0x02, //   INPUT (Data,Var,Abs) - Modifier byte
    0x95, 0x01, //   REPORT_COUNT (1)
    0x75, 0x08, //   REPORT_SIZE (8)
    0x81, 0x01, //   INPUT (Const,Var,Abs) - Reserved byte
    0x95, 0x06, //   REPORT_COUNT (6)
    0x75, 0x08, //   REPORT_SIZE (8)
    0x15, 0x00, //   LOGICAL_MINIMUM (0)
    0x25, 0x65, //   LOGICAL_MAXIMUM (101)
    0x05, 0x07, //   USAGE_PAGE (Keyboard/Keypad)
    0x19, 0x00, //   USAGE_MINIMUM (0)
    0x29, 0x65, //   USAGE_MAXIMUM (101)
    0x81, 0x00, //   INPUT (Data,Ary,Abs) - 6 keycodes
    0xC0        // END_COLLECTION
};

bool ascii_to_hid(char c, uint8_t& mod, uint8_t& keycode) {
  mod = 0;
  keycode = 0;
  if (c >= 'a' && c <= 'z') {
    keycode = static_cast<uint8_t>(0x04 + (c - 'a'));
    return true;
  }
  if (c >= 'A' && c <= 'Z') {
    mod = kModLeftShift;
    keycode = static_cast<uint8_t>(0x04 + (c - 'A'));
    return true;
  }
  if (c >= '1' && c <= '9') {
    keycode = static_cast<uint8_t>(0x1E + (c - '1'));
    return true;
  }
  if (c == '0') {
    keycode = 0x27;
    return true;
  }

  switch (c) {
    case '\n': keycode = kKeyEnter; return true;
    case '\t': keycode = kKeyTab; return true;
    case ' ':  keycode = 0x2C; return true;
    case '-':  keycode = 0x2D; return true;
    case '_':  mod = kModLeftShift; keycode = 0x2D; return true;
    case '=':  keycode = 0x2E; return true;
    case '+':  mod = kModLeftShift; keycode = 0x2E; return true;
    case '[':  keycode = 0x2F; return true;
    case '{':  mod = kModLeftShift; keycode = 0x2F; return true;
    case ']':  keycode = 0x30; return true;
    case '}':  mod = kModLeftShift; keycode = 0x30; return true;
    case '\\': keycode = 0x31; return true;
    case '|':  mod = kModLeftShift; keycode = 0x31; return true;
    case ';':  keycode = 0x33; return true;
    case ':':  mod = kModLeftShift; keycode = 0x33; return true;
    case '\'': keycode = 0x34; return true;
    case '"':  mod = kModLeftShift; keycode = 0x34; return true;
    case '`':  keycode = 0x35; return true;
    case '~':  mod = kModLeftShift; keycode = 0x35; return true;
    case ',':  keycode = 0x36; return true;
    case '<':  mod = kModLeftShift; keycode = 0x36; return true;
    case '.':  keycode = 0x37; return true;
    case '>':  mod = kModLeftShift; keycode = 0x37; return true;
    case '/':  keycode = 0x38; return true;
    case '?':  mod = kModLeftShift; keycode = 0x38; return true;
    case '!':  mod = kModLeftShift; keycode = 0x1E; return true;
    case '@':  mod = kModLeftShift; keycode = 0x1F; return true;
    case '#':  mod = kModLeftShift; keycode = 0x20; return true;
    case '$':  mod = kModLeftShift; keycode = 0x21; return true;
    case '%':  mod = kModLeftShift; keycode = 0x22; return true;
    case '^':  mod = kModLeftShift; keycode = 0x23; return true;
    case '&':  mod = kModLeftShift; keycode = 0x24; return true;
    case '*':  mod = kModLeftShift; keycode = 0x25; return true;
    case '(':  mod = kModLeftShift; keycode = 0x26; return true;
    case ')':  mod = kModLeftShift; keycode = 0x27; return true;
    default:
      return false;
  }
}

NimBLEServer* g_server = nullptr;
NimBLEHIDDevice* g_hid = nullptr;
NimBLECharacteristic* g_input_report = nullptr;
volatile uint16_t g_conn_handle = BLE_HS_CONN_HANDLE_NONE;

volatile bool* g_enabled_ptr = nullptr;
volatile bool* g_conn_ptr = nullptr;
volatile bool* g_auth_ptr = nullptr;
volatile bool* g_bonded_ptr = nullptr;
volatile bool* g_enc_ptr = nullptr;
volatile bool* g_pk_active_ptr = nullptr;
volatile bool* g_confirm_mode_ptr = nullptr;
volatile int8_t* g_confirm_result_ptr = nullptr;
volatile uint32_t* g_pk_ptr = nullptr;
volatile bool* g_dirty_ptr = nullptr;
volatile bool* g_sec_req_pending_ptr = nullptr;
volatile uint32_t* g_conn_time_ptr = nullptr;
volatile uint32_t* g_conn_count_ptr = nullptr;
volatile uint32_t* g_auth_fail_ptr = nullptr;

class QVaultServerCallbacks : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    if (desc != nullptr) {
      g_conn_handle = desc->conn_handle;
      // Reject stray connections if BLE was turned off before handshake finished.
      if (!g_enabled_ptr || !*g_enabled_ptr) {
        if (pServer != nullptr) pServer->disconnect(desc->conn_handle);
        return;
      }
      const bool already_sec = (desc->sec_state.encrypted && desc->sec_state.authenticated);
      if (g_conn_count_ptr) ++(*g_conn_count_ptr);
      if (g_conn_ptr) *g_conn_ptr = true;
      if (g_enc_ptr) *g_enc_ptr = desc->sec_state.encrypted;
      if (g_bonded_ptr) *g_bonded_ptr = desc->sec_state.bonded;
      if (g_auth_ptr) *g_auth_ptr = already_sec;
      if (g_conn_time_ptr) *g_conn_time_ptr = millis();
      if (g_sec_req_pending_ptr) {
        // Schedule a gentle Slave Security Request from main loop ONLY for already-bonded peers
        // that haven't initiated re-encryption on their own after 250ms.
        const bool is_bonded = NimBLEDevice::isBonded(NimBLEAddress(desc->peer_id_addr));
        *g_sec_req_pending_ptr = (!already_sec && is_bonded);
      }
      if (g_dirty_ptr) *g_dirty_ptr = true;
      if (already_sec && pServer != nullptr) {
        pServer->updateConnParams(desc->conn_handle, 6, 12, 0, 200);
      }
    } else {
      if (g_conn_count_ptr) ++(*g_conn_count_ptr);
      if (g_conn_ptr) *g_conn_ptr = true;
      if (g_enc_ptr) *g_enc_ptr = false;
      if (g_bonded_ptr) *g_bonded_ptr = false;
      if (g_auth_ptr) *g_auth_ptr = false;
      if (g_dirty_ptr) *g_dirty_ptr = true;
    }
  }

  void onDisconnect(NimBLEServer* pServer) override {
    g_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    if (g_conn_ptr) *g_conn_ptr = false;
    if (g_enc_ptr) *g_enc_ptr = false;
    if (g_bonded_ptr) *g_bonded_ptr = false;
    if (g_auth_ptr) *g_auth_ptr = false;
    if (g_pk_active_ptr) *g_pk_active_ptr = false;
    if (g_confirm_mode_ptr) *g_confirm_mode_ptr = false;
    if (g_confirm_result_ptr) *g_confirm_result_ptr = -1;
    if (g_sec_req_pending_ptr) *g_sec_req_pending_ptr = false;
    if (g_pk_ptr) *g_pk_ptr = 0;
    if (g_dirty_ptr) *g_dirty_ptr = true;
    if (g_enabled_ptr && *g_enabled_ptr && pServer != nullptr) {
      NimBLEDevice::startAdvertising();
    }
  }
};

class QVaultSecurityCallbacks : public NimBLESecurityCallbacks {
  uint32_t onPassKeyRequest() override {
    const uint32_t pk = esp_random() % 1000000U;
    if (g_pk_ptr) *g_pk_ptr = pk;
    if (g_confirm_mode_ptr) *g_confirm_mode_ptr = false;
    if (g_pk_active_ptr) *g_pk_active_ptr = true;
    if (g_dirty_ptr) *g_dirty_ptr = true;
    return pk;
  }

  void onPassKeyNotify(uint32_t pass_key) override {
    if (g_pk_ptr) *g_pk_ptr = pass_key;
    if (g_confirm_mode_ptr) *g_confirm_mode_ptr = false;
    if (g_pk_active_ptr) *g_pk_active_ptr = true;
    if (g_dirty_ptr) *g_dirty_ptr = true;
  }

  bool onConfirmPIN(uint32_t pass_key) override {
    if (g_pk_ptr) *g_pk_ptr = pass_key;
    if (g_confirm_result_ptr) *g_confirm_result_ptr = 0;
    if (g_confirm_mode_ptr) *g_confirm_mode_ptr = true;
    if (g_pk_active_ptr) *g_pk_active_ptr = true;
    if (g_dirty_ptr) *g_dirty_ptr = true;

    const uint32_t start_ms = millis();
    while (g_enabled_ptr && *g_enabled_ptr && (millis() - start_ms) < kConfirmTimeoutMs) {
      const int8_t res = g_confirm_result_ptr ? *g_confirm_result_ptr : -1;
      if (res != 0) {
        if (g_confirm_mode_ptr) *g_confirm_mode_ptr = false;
        if (g_pk_active_ptr) *g_pk_active_ptr = false;
        if (g_dirty_ptr) *g_dirty_ptr = true;
        return (res > 0);
      }
      delay(25);
    }

    if (g_confirm_mode_ptr) *g_confirm_mode_ptr = false;
    if (g_pk_active_ptr) *g_pk_active_ptr = false;
    if (g_dirty_ptr) *g_dirty_ptr = true;
    return false;
  }

  bool onSecurityRequest() override {
    return true;
  }

  void onAuthenticationComplete(ble_gap_conn_desc* desc) override {
    const bool enc = (desc != nullptr && desc->sec_state.encrypted);
    const bool bonded = (desc != nullptr && desc->sec_state.bonded);
    const bool ok = (desc != nullptr && enc && desc->sec_state.authenticated);
    if (g_confirm_mode_ptr) *g_confirm_mode_ptr = false;
    if (g_confirm_result_ptr) *g_confirm_result_ptr = 0;
    if (g_pk_active_ptr) *g_pk_active_ptr = false;
    if (g_sec_req_pending_ptr) *g_sec_req_pending_ptr = false;
    if (g_pk_ptr) *g_pk_ptr = 0;
    if (g_enc_ptr) *g_enc_ptr = enc;
    if (g_bonded_ptr) *g_bonded_ptr = bonded;
    if (g_auth_ptr) *g_auth_ptr = ok;
    if (!ok && g_auth_fail_ptr) ++(*g_auth_fail_ptr);
    if (g_dirty_ptr) *g_dirty_ptr = true;

    if (ok && g_server != nullptr && desc != nullptr) {
      // Request fast 7.5ms-15ms HID intervals only AFTER pairing/auth completes.
      g_server->updateConnParams(desc->conn_handle, 6, 12, 0, 200);
    } else if (!ok && g_server != nullptr && desc != nullptr) {
      g_server->disconnect(desc->conn_handle);
    }
  }
};

QVaultServerCallbacks g_server_cbs;
QVaultSecurityCallbacks g_sec_cbs;

} // namespace

bool BleHid::start(int battery_pct) {
  if (enabled_) {
    return true;
  }

  connected_ = false;
  authenticated_ = false;
  passkey_active_ = false;
  confirm_mode_ = false;
  confirm_result_ = 0;
  passkey_ = 0;
  dirty_ = true;

  g_enabled_ptr = &enabled_;
  g_conn_ptr = &connected_;
  g_auth_ptr = &authenticated_;
  g_bonded_ptr = &last_bonded_;
  g_enc_ptr = &last_encrypted_;
  g_pk_active_ptr = &passkey_active_;
  g_confirm_mode_ptr = &confirm_mode_;
  g_confirm_result_ptr = &confirm_result_;
  g_pk_ptr = &passkey_;
  g_dirty_ptr = &dirty_;
  g_sec_req_pending_ptr = &sec_req_pending_;
  g_conn_time_ptr = &conn_time_ms_;
  g_conn_count_ptr = &connect_count_;
  g_auth_fail_ptr = &auth_fail_count_;

  if (!initialized_) {
    // Initialize NimBLE exactly ONCE (on first user opt-in) so boot stays air-gapped
    // and subsequent stop()/start() cycles preserve IRK, NVS bonds, and GATT handles.
    NimBLEDevice::init(QVAULT_BLE_DEVICE_NAME);
    NimBLEDevice::setPower(ESP_PWR_LVL_N0);
    NimBLEDevice::setSecurityIOCap(BLE_HS_IO_DISPLAY_YESNO);
    NimBLEDevice::setSecurityAuth(true, true, true); // Bonding + MITM + LE Secure Connections
    NimBLEDevice::setSecurityInitKey(BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID);
    NimBLEDevice::setSecurityRespKey(BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID);
    NimBLEDevice::setSecurityCallbacks(&g_sec_cbs);

    g_server = NimBLEDevice::createServer();
    g_server->setCallbacks(&g_server_cbs);

    g_hid = new NimBLEHIDDevice(g_server);
    g_input_report = g_hid->inputReport(kReportIdKeyboard);
    g_hid->manufacturer()->setValue(QVAULT_USB_MANUFACTURER);
    g_hid->pnp(0x02, 0xE502, 0xA111, 0x0210);
    g_hid->hidInfo(0x00, 0x01);
    g_hid->reportMap(const_cast<uint8_t*>(kHidReportMap), sizeof(kHidReportMap));
    g_hid->startServices();

    NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
    adv->setAppearance(HID_KEYBOARD);
    adv->addServiceUUID(g_hid->hidService()->getUUID());
    adv->setName(QVAULT_BLE_DEVICE_NAME);
    adv->setScanResponse(true);
    adv->setMinInterval(0x20); // 20 ms fast reconnect advertising
    adv->setMaxInterval(0x40); // 40 ms
    adv->setMinPreferred(0x06);
    adv->setMaxPreferred(0x12);

    initialized_ = true;
  }

  const uint8_t batt = (battery_pct < 0) ? 100 : (battery_pct > 100 ? 100 : static_cast<uint8_t>(battery_pct));
  if (g_hid != nullptr) {
    g_hid->setBatteryLevel(batt);
  }

  enabled_ = true;
  NimBLEDevice::startAdvertising();
  return true;
}

void BleHid::stop() {
  if (!enabled_) {
    return;
  }
  confirm_result_ = -1;
  enabled_ = false;
  connected_ = false;
  authenticated_ = false;
  last_bonded_ = false;
  last_encrypted_ = false;
  passkey_active_ = false;
  confirm_mode_ = false;
  sec_req_pending_ = false;
  passkey_ = 0;
  dirty_ = true;

  if (!initialized_) {
    return;
  }

  NimBLEDevice::stopAdvertising();
  if (g_server != nullptr && g_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
    g_server->disconnect(g_conn_handle);
    g_conn_handle = BLE_HS_CONN_HANDLE_NONE;
  }
}

void BleHid::respond_confirm(bool accept) {
  confirm_result_ = accept ? 1 : -1;
}

bool BleHid::is_ready() const {
  return enabled_ && connected_ && authenticated_ && (g_input_report != nullptr);
}

BleStatus BleHid::status() const {
  if (!enabled_) return BleStatus::Off;
  if (connected_ && authenticated_) return BleStatus::ConnectedReady;
  if (connected_) return BleStatus::ConnectedPairing;
  return BleStatus::Advertising;
}

bool BleHid::consume_dirty() {
  if (!dirty_) return false;
  dirty_ = false;
  return true;
}

void BleHid::poll() {
  if (!enabled_ || !connected_ || authenticated_ || passkey_active_ || !sec_req_pending_) {
    return;
  }
  if (g_conn_handle == BLE_HS_CONN_HANDLE_NONE) {
    sec_req_pending_ = false;
    return;
  }
  if ((millis() - conn_time_ms_) >= 250U) {
    sec_req_pending_ = false;
    NimBLEDevice::startSecurity(g_conn_handle);
  }
}

bool BleHid::send_hid_key(uint8_t modifier, uint8_t keycode) {
  if (!is_ready()) {
    return false;
  }
  uint8_t report[8] = {modifier, 0, keycode, 0, 0, 0, 0, 0};
  g_input_report->setValue(report, sizeof(report));
  g_input_report->notify();
  delay(QVAULT_BLE_KEY_DELAY_MS);
  send_release_all();
  delay(QVAULT_BLE_KEY_DELAY_MS);
  return true;
}

void BleHid::send_release_all() {
  if (g_input_report == nullptr) {
    return;
  }
  uint8_t empty[8] = {0};
  g_input_report->setValue(empty, sizeof(empty));
  g_input_report->notify();
}

bool BleHid::type_string(const char* text) {
  if (!is_ready() || text == nullptr) {
    return false;
  }
  const size_t len = strlen(text);
  for (size_t i = 0; i < len; ++i) {
    uint8_t mod = 0;
    uint8_t keycode = 0;
    if (ascii_to_hid(text[i], mod, keycode)) {
      if (!send_hid_key(mod, keycode)) {
        return false;
      }
    }
  }
  send_release_all();
  return true;
}

bool BleHid::type_macro(const char* username, const char* password, bool press_enter) {
  if (!is_ready()) {
    return false;
  }
  if (username != nullptr && username[0] != '\0') {
    if (!type_string(username)) return false;
    if (!send_hid_key(0, kKeyTab)) return false;
    delay(80);
  }
  if (password != nullptr && password[0] != '\0') {
    if (!type_string(password)) return false;
  }
  if (press_enter) {
    delay(40);
    if (!send_hid_key(0, kKeyEnter)) return false;
  }
  send_release_all();
  return true;
}

void BleHid::clear_bonds() {
  if (initialized_) {
    NimBLEDevice::deleteAllBonds();
  }
  last_bonded_ = false;
  last_encrypted_ = false;
  authenticated_ = false;
}

int BleHid::bond_count() const {
  return initialized_ ? NimBLEDevice::getNumBonds() : 0;
}

#else

bool BleHid::start(int battery_pct) { (void)battery_pct; return false; }
void BleHid::stop() {}
bool BleHid::is_ready() const { return false; }
BleStatus BleHid::status() const { return BleStatus::Off; }
void BleHid::respond_confirm(bool accept) { (void)accept; }
bool BleHid::consume_dirty() { return false; }
void BleHid::poll() {}
bool BleHid::type_string(const char* text) { (void)text; return false; }
bool BleHid::type_macro(const char* u, const char* p, bool e) { (void)u; (void)p; (void)e; return false; }
void BleHid::clear_bonds() {}
int BleHid::bond_count() const { return 0; }

#endif

} // namespace qvault::ble
