#include "bluetti_ble.h"

#ifdef USE_ESP32

#include <algorithm>
#include <cmath>

#include "esphome/core/application.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

#include "pr100v2.h"

namespace esphome::bluetti_ble {

ESPHOME_LOG_TAG(TAG, "bluetti_ble");

namespace {

constexpr uint32_t HANDSHAKE_TIMEOUT_MS = 12000;
constexpr uint32_t RESPONSE_TIMEOUT_MS = 5000;
// Minimum spacing between the starts of two handshakes on this board, so two units never handshake at once.
constexpr uint32_t HANDSHAKE_STAGGER_MS = 6000;
constexpr uint32_t MAX_BACKOFF_MS = 60000;
constexpr uint8_t MAX_CONSECUTIVE_ERRORS = 3;

uint32_t next_handshake_slot_ms = 0;  // shared by all units on this board

bool random_fn(uint8_t *out, size_t len) { return random_bytes(out, len); }

}  // namespace

// ---- Switch -----------------------------------------------------------------------------------

void BluettiSwitch::setup() {
  if (this->kind_ != PAUSE)
    return;
  // Restore the pause state. Applied from the next loop so that the BLE client has finished its own setup.
  bool paused = this->get_initial_state_with_restore_mode().value_or(false);
  this->publish_state(paused);
  if (paused)
    this->defer([this, paused]() { this->parent_->apply_pause_restore(paused); });
}

void BluettiSwitch::dump_config() {
  const char *what = this->kind_ == AC_OUTPUT ? "AC output" : (this->kind_ == DC_OUTPUT ? "DC output" : "Pause");
  LOG_SWITCH("", "Bluetti Switch", this);
  ESP_LOGCONFIG(TAG, "  Function: %s", what);
}

void BluettiSwitch::write_state(bool state) { this->parent_->switch_command(this->kind_, state); }

// ---- Node -------------------------------------------------------------------------------------

BluettiBLE::BluettiBLE() : session_(this, random_fn) {}

void BluettiBLE::dump_config() {
  ESP_LOGCONFIG(TAG,
                "Bluetti BLE (PR100V2):\n"
                "  Address: %s\n"
                "  Poll interval: %" PRIu32 " ms",
                this->parent()->address_str(), this->update_interval_ms_);
}

void BluettiBLE::gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                                     esp_ble_gattc_cb_param_t *param) {
  switch (event) {
    case ESP_GATTC_OPEN_EVT:
      if (param->open.status == ESP_GATT_OK)
        this->on_connected_();
      break;
    case ESP_GATTC_CFG_MTU_EVT:
      if (param->cfg_mtu.status == ESP_GATT_OK) {
        this->mtu_ = param->cfg_mtu.mtu;
        ESP_LOGD(TAG, "[%s] MTU %u", this->parent()->address_str(), this->mtu_);
      }
      break;
    case ESP_GATTC_SEARCH_CMPL_EVT:
      this->on_services_found_();
      break;
    case ESP_GATTC_REG_FOR_NOTIFY_EVT:
      if (param->reg_for_notify.handle != this->notify_handle_)
        break;
      if (param->reg_for_notify.status != ESP_GATT_OK) {
        this->fail_connection_("notification registration failed");
        break;
      }
      // The handles are cached, so the parent may release its GATT cache now.
      this->node_state = esp32_ble_tracker::ClientState::ESTABLISHED;
      ESP_LOGI(TAG, "[%s] Subscribed, waiting for the device's challenge", this->parent()->address_str());
      this->set_timeout("handshake", HANDSHAKE_TIMEOUT_MS, [this]() {
        if (!this->session_.ready())
          this->fail_connection_("handshake timeout");
      });
      break;
    case ESP_GATTC_NOTIFY_EVT:
      if (param->notify.conn_id == this->parent()->get_conn_id() && param->notify.handle == this->notify_handle_)
        this->on_notify_(param->notify.value, param->notify.value_len);
      break;
    case ESP_GATTC_WRITE_CHAR_EVT:
      if (param->write.conn_id == this->parent()->get_conn_id() && param->write.status != ESP_GATT_OK) {
        ESP_LOGW(TAG, "[%s] GATT write failed, status %d", this->parent()->address_str(), param->write.status);
        this->fail_connection_("GATT write failed");
      }
      break;
    case ESP_GATTC_CLOSE_EVT:
    case ESP_GATTC_DISCONNECT_EVT:
      this->on_disconnected_();
      break;
    default:
      break;
  }
}

void BluettiBLE::on_connected_() {
  ESP_LOGI(TAG, "[%s] BLE connected", this->parent()->address_str());
  this->connection_up_ = true;
  this->session_.reset();
  this->queue_.clear();
  this->pending_valid_ = false;
  this->was_ready_ = false;
  this->consecutive_errors_ = 0;
  this->notify_handle_ = 0;
  this->write_handle_ = 0;
  this->mtu_ = 23;
}

void BluettiBLE::on_services_found_() {
  const uint16_t gattc_if = this->parent()->get_gattc_if();
  const uint16_t conn_id = this->parent()->get_conn_id();

  auto find = [&](uint16_t uuid16, esp_gattc_char_elem_t *out) -> bool {
    esp_bt_uuid_t uuid{};
    uuid.len = ESP_UUID_LEN_16;
    uuid.uuid.uuid16 = uuid16;
    uint16_t count = 1;
    esp_gatt_status_t st = esp_ble_gattc_get_char_by_uuid(gattc_if, conn_id, 0x0001, 0xFFFF, uuid, out, &count);
    return st == ESP_GATT_OK && count == 1;
  };

  esp_gattc_char_elem_t notify_chr{}, write_chr{};
  if (!find(0xFF01, &notify_chr) || !find(0xFF02, &write_chr)) {
    ESP_LOGW(TAG, "[%s] FF01/FF02 characteristics not found, is this a PR100V2?", this->parent()->address_str());
    this->fail_connection_("characteristics not found");
    return;
  }
  this->notify_handle_ = notify_chr.char_handle;
  this->write_handle_ = write_chr.char_handle;
  // Prefer write-with-response (long writes are handled by the stack); fall back to write-without-response.
  if (write_chr.properties & ESP_GATT_CHAR_PROP_BIT_WRITE)
    this->write_type_ = ESP_GATT_WRITE_TYPE_RSP;
  else
    this->write_type_ = ESP_GATT_WRITE_TYPE_NO_RSP;
  ESP_LOGI(TAG, "[%s] FF01 handle 0x%04x (props 0x%02x), FF02 handle 0x%04x (props 0x%02x), write mode %s",
           this->parent()->address_str(), this->notify_handle_, notify_chr.properties, this->write_handle_,
           write_chr.properties, this->write_type_ == ESP_GATT_WRITE_TYPE_RSP ? "with response" : "no response");

  // Stagger: never start two handshakes close together on one board.
  uint32_t now = millis();
  uint32_t slot = next_handshake_slot_ms;
  uint32_t delay = (static_cast<int32_t>(slot - now) > 0) ? (slot - now) : 0;
  next_handshake_slot_ms = now + delay + HANDSHAKE_STAGGER_MS;
  if (delay > 0) {
    ESP_LOGD(TAG, "[%s] Delaying subscription by %" PRIu32 " ms", this->parent()->address_str(), delay);
  }

  this->set_timeout("subscribe", delay, [this]() {
    if (!this->connection_up_)
      return;
    esp_err_t err = this->parent()->register_for_notify(this->notify_handle_);
    if (err != ESP_OK) {
      ESP_LOGW(TAG, "[%s] register_for_notify failed: %d", this->parent()->address_str(), err);
      this->fail_connection_("register_for_notify failed");
    }
  });
}

void BluettiBLE::on_disconnected_() {
  if (!this->connection_up_)
    return;
  ESP_LOGW(TAG, "[%s] BLE disconnected", this->parent()->address_str());
  this->connection_up_ = false;
  this->cancel_timeout("subscribe");
  this->cancel_timeout("handshake");
  this->cancel_timeout("response");
  this->cancel_interval("poll");
  this->queue_.clear();
  this->pending_valid_ = false;
  this->was_ready_ = false;
  this->session_.reset();
  this->publish_unavailable_();
}

void BluettiBLE::publish_unavailable_() {
  for (sensor::Sensor *s : {soc_, time_remaining_, ac_out_, dc_out_, ac_in_, dc_in_, ac_in_voltage_}) {
    if (s != nullptr)
      s->publish_state(NAN);
  }
  if (this->connected_ != nullptr)
    this->connected_->publish_state(false);
}

void BluettiBLE::fail_connection_(const char *reason) {
  ESP_LOGW(TAG, "[%s] Dropping connection: %s", this->parent()->address_str(), reason);
  if (this->failures_ < 255)
    this->failures_++;
  uint32_t backoff = std::min<uint32_t>(5000u << std::min<uint8_t>(this->failures_ - 1, 4), MAX_BACKOFF_MS);
  ESP_LOGI(TAG, "[%s] Reconnecting in %" PRIu32 " ms", this->parent()->address_str(), backoff);
  this->on_disconnected_();
  this->connection_up_ = false;
  // Disabling the client disconnects it and stops it from reconnecting until the backoff has passed.
  this->parent()->set_enabled(false);
  this->set_timeout("reenable", backoff, [this]() {
    if (!this->paused_)
      this->parent()->set_enabled(true);
  });
}

void BluettiBLE::on_notify_(const uint8_t *data, size_t len) {
  char hex[format_hex_pretty_size(12)];
  format_hex_pretty_to(hex, data, std::min<size_t>(len, 12));
  ESP_LOGD(TAG, "[%s] notify %u bytes: %s", this->parent()->address_str(), static_cast<unsigned>(len), hex);
  this->session_.on_notify(data, len);
  this->check_session_state_();
}

void BluettiBLE::check_session_state_() {
  using bluetti::SessionState;
  if (this->session_.state() == SessionState::FAILED) {
    ESP_LOGW(TAG, "[%s] Session error: %s (last handshake message type %u, session state was %u)",
             this->parent()->address_str(), bluetti::session_error_str(this->session_.error()),
             this->session_.last_kex_type(), static_cast<unsigned>(this->session_.last_kex_state()));
    this->fail_connection_("session error");
    return;
  }
  if (this->session_.ready() && !this->was_ready_) {
    this->was_ready_ = true;
    this->handshake_done_();
  }
}

void BluettiBLE::handshake_done_() {
  this->cancel_timeout("handshake");
  ESP_LOGI(TAG, "[%s] Encrypted session established", this->parent()->address_str());
  if (this->connected_ != nullptr)
    this->connected_->publish_state(true);
  this->enqueue_poll_();
  this->set_interval("poll", this->update_interval_ms_, [this]() { this->enqueue_poll_(); });
}

// ---- Requests ---------------------------------------------------------------------------------

void BluettiBLE::enqueue_poll_() {
  if (!this->session_.ready())
    return;
  if (!this->queue_.empty() || this->pending_valid_) {
    ESP_LOGD(TAG, "[%s] Previous poll still running, skipping", this->parent()->address_str());
    return;
  }
  using namespace bluetti::pr100v2;
  for (uint16_t reg : {REG_SOC, REG_TIME_REMAINING, REG_DC_OUTPUT_POWER, REG_AC_OUTPUT_POWER, REG_DC_INPUT_POWER,
                       REG_AC_INPUT_POWER, REG_AC_INPUT_VOLTAGE, REG_CTRL_AC, REG_CTRL_DC})
    this->enqueue_({false, reg, 0});
}

void BluettiBLE::enqueue_(Request r, bool front) {
  if (front)
    this->queue_.push_front(r);
  else
    this->queue_.push_back(r);
  this->pump_();
}

void BluettiBLE::pump_() {
  if (!this->session_.ready() || this->pending_valid_ || this->queue_.empty())
    return;
  this->pending_ = this->queue_.front();
  this->queue_.pop_front();
  this->pending_valid_ = true;

  std::vector<uint8_t> frame = this->pending_.write ? bluetti::build_write(this->pending_.address, this->pending_.value)
                                                    : bluetti::build_read(this->pending_.address, 1);
  std::vector<uint8_t> enc;
  if (!this->session_.encrypt_command(frame.data(), frame.size(), enc)) {
    this->fail_connection_("encrypt failed");
    return;
  }
  this->set_timeout("response", RESPONSE_TIMEOUT_MS, [this]() { this->on_response_timeout_(); });
  this->gatt_write_(enc.data(), enc.size());
}

void BluettiBLE::on_response_timeout_() {
  ESP_LOGW(TAG, "[%s] No response to %s of register %u", this->parent()->address_str(),
           this->pending_.write ? "write" : "read", this->pending_.address);
  this->fail_connection_("response timeout");
}

void BluettiBLE::session_data(const uint8_t *data, size_t len) {
  if (!this->pending_valid_) {
    ESP_LOGD(TAG, "[%s] Unsolicited data (%u bytes) ignored", this->parent()->address_str(),
             static_cast<unsigned>(len));
    return;
  }
  this->cancel_timeout("response");
  Request req = this->pending_;
  this->pending_valid_ = false;

  using bluetti::FrameStatus;
  if (req.write) {
    FrameStatus st = bluetti::parse_write_response(data, len, req.address, req.value);
    if (st == FrameStatus::OK) {
      this->consecutive_errors_ = 0;
      ESP_LOGI(TAG, "[%s] Write of register %u = %u acknowledged", this->parent()->address_str(), req.address,
               req.value);
      // Read the register back so the entity shows what the unit reports.
      this->enqueue_({false, req.address, 0}, true);
    } else {
      ESP_LOGW(TAG, "[%s] Write of register %u not acknowledged (status %d)", this->parent()->address_str(),
               req.address, static_cast<int>(st));
      this->consecutive_errors_++;
      // Restore the switch to the last known state.
      this->enqueue_({false, req.address, 0}, true);
    }
  } else {
    const uint8_t *body = nullptr;
    FrameStatus st = bluetti::parse_read_response(data, len, 1, &body);
    if (st == FrameStatus::OK) {
      this->consecutive_errors_ = 0;
      this->failures_ = 0;
      uint16_t raw = bluetti::be16(body);
      ESP_LOGD(TAG, "[%s] Register %u = %u", this->parent()->address_str(), req.address, raw);
      this->apply_read_(req.address, raw);
    } else {
      ESP_LOGW(TAG, "[%s] Bad response for register %u (status %d, %u bytes)", this->parent()->address_str(),
               req.address, static_cast<int>(st), static_cast<unsigned>(len));
      this->consecutive_errors_++;
    }
  }
  if (this->consecutive_errors_ >= MAX_CONSECUTIVE_ERRORS) {
    this->fail_connection_("too many bad responses");
    return;
  }
  this->pump_();
}

void BluettiBLE::apply_read_(uint16_t address, uint16_t raw) {
  using namespace bluetti::pr100v2;
  auto pub = [](sensor::Sensor *s, float v) {
    if (s != nullptr)
      s->publish_state(v);
  };
  switch (address) {
    case REG_SOC:
      pub(this->soc_, raw);
      break;
    case REG_TIME_REMAINING:
      pub(this->time_remaining_, raw);
      break;
    case REG_DC_OUTPUT_POWER:
      pub(this->dc_out_, raw);
      break;
    case REG_AC_OUTPUT_POWER:
      pub(this->ac_out_, raw);
      break;
    case REG_DC_INPUT_POWER:
      pub(this->dc_in_, raw);
      break;
    case REG_AC_INPUT_POWER:
      pub(this->ac_in_, raw);
      break;
    case REG_AC_INPUT_VOLTAGE:
      pub(this->ac_in_voltage_, voltage_from_raw(raw));
      break;
    case REG_CTRL_AC:
      if (this->ac_switch_ != nullptr && raw <= 1)
        this->ac_switch_->publish_state(raw == 1);
      break;
    case REG_CTRL_DC:
      if (this->dc_switch_ != nullptr && raw <= 1)
        this->dc_switch_->publish_state(raw == 1);
      break;
    default:
      break;
  }
}

// ---- Writes to the device ---------------------------------------------------------------------

void BluettiBLE::gatt_write_(const uint8_t *data, size_t len) {
  const int gattc_if = this->parent()->get_gattc_if();
  const uint16_t conn_id = this->parent()->get_conn_id();
  // Write with response: the stack splits long writes itself. Without response we split to the MTU.
  size_t chunk = (this->write_type_ == ESP_GATT_WRITE_TYPE_RSP) ? len : std::max<size_t>(this->mtu_ - 3, 20);
  for (size_t off = 0; off < len; off += chunk) {
    size_t n = std::min(chunk, len - off);
    esp_err_t err = esp_ble_gattc_write_char(gattc_if, conn_id, this->write_handle_, n,
                                             const_cast<uint8_t *>(data + off), this->write_type_,
                                             ESP_GATT_AUTH_REQ_NONE);
    if (err != ESP_OK) {
      ESP_LOGW(TAG, "[%s] esp_ble_gattc_write_char failed: %d", this->parent()->address_str(), err);
      this->fail_connection_("GATT write error");
      return;
    }
  }
}

void BluettiBLE::session_write(const uint8_t *data, size_t len) {
  ESP_LOGD(TAG, "[%s] Handshake write, %u bytes", this->parent()->address_str(), static_cast<unsigned>(len));
  this->gatt_write_(data, len);
}

// ---- Switch commands --------------------------------------------------------------------------

void BluettiBLE::switch_command(BluettiSwitch::Kind kind, bool state) {
  if (kind == BluettiSwitch::PAUSE) {
    this->set_paused_(state);
    return;
  }
  uint16_t reg = kind == BluettiSwitch::AC_OUTPUT ? bluetti::pr100v2::REG_CTRL_AC : bluetti::pr100v2::REG_CTRL_DC;
  BluettiSwitch *sw = kind == BluettiSwitch::AC_OUTPUT ? this->ac_switch_ : this->dc_switch_;
  if (!this->session_.ready()) {
    ESP_LOGW(TAG, "[%s] Not connected, cannot switch register %u", this->parent()->address_str(), reg);
    if (sw != nullptr)
      sw->publish_state(sw->state);  // revert the UI
    return;
  }
  ESP_LOGI(TAG, "[%s] Writing register %u = %d", this->parent()->address_str(), reg, state ? 1 : 0);
  this->enqueue_({true, reg, static_cast<uint16_t>(state ? 1 : 0)}, true);
}

void BluettiBLE::apply_pause_restore(bool paused) { this->set_paused_(paused); }

void BluettiBLE::set_paused_(bool paused) {
  if (paused == this->paused_)
    return;
  this->paused_ = paused;
  if (this->pause_switch_ != nullptr)
    this->pause_switch_->publish_state(paused);
  this->cancel_timeout("reenable");
  if (paused) {
    ESP_LOGI(TAG, "[%s] Paused: releasing the unit", this->parent()->address_str());
    this->parent()->set_enabled(false);
    this->on_disconnected_();
  } else {
    ESP_LOGI(TAG, "[%s] Resumed", this->parent()->address_str());
    this->failures_ = 0;
    this->parent()->set_enabled(true);
  }
}

}  // namespace esphome::bluetti_ble

#endif  // USE_ESP32
