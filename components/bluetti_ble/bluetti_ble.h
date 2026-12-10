#pragma once

#include "esphome/core/component.h"

#ifdef USE_ESP32

#include <deque>
#include <vector>

#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/ble_client/ble_client.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/switch/switch.h"

#include "framing.h"
#include "session.h"

#include <esp_gattc_api.h>

namespace esphome::bluetti_ble {

class BluettiBLE;

// One switch class for all three switch kinds.
class BluettiSwitch final : public switch_::Switch, public Component {
 public:
  enum Kind : uint8_t { AC_OUTPUT = 0, DC_OUTPUT = 1, PAUSE = 2 };
  void set_parent(BluettiBLE *parent) { this->parent_ = parent; }
  void set_kind(uint8_t kind) { this->kind_ = static_cast<Kind>(kind); }
  Kind kind() const { return this->kind_; }
  void setup() override;
  void dump_config() override;

 protected:
  void write_state(bool state) override;
  BluettiBLE *parent_{nullptr};
  Kind kind_{AC_OUTPUT};
};

// One PR100V2 unit: owns the encrypted session over a ble_client connection.
class BluettiBLE final : public Component, public ble_client::BLEClientNode, public bluetti::SessionSink {
 public:
  BluettiBLE();

  void setup() override {}
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::DATA; }

  void gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                           esp_ble_gattc_cb_param_t *param) override;

  // Configuration
  void set_update_interval(uint32_t ms) { this->update_interval_ms_ = ms; }
  void set_soc_sensor(sensor::Sensor *s) { this->soc_ = s; }
  void set_time_remaining_sensor(sensor::Sensor *s) { this->time_remaining_ = s; }
  void set_ac_output_power_sensor(sensor::Sensor *s) { this->ac_out_ = s; }
  void set_dc_output_power_sensor(sensor::Sensor *s) { this->dc_out_ = s; }
  void set_ac_input_power_sensor(sensor::Sensor *s) { this->ac_in_ = s; }
  void set_dc_input_power_sensor(sensor::Sensor *s) { this->dc_in_ = s; }
  void set_ac_input_voltage_sensor(sensor::Sensor *s) { this->ac_in_voltage_ = s; }
  void set_connected_binary_sensor(binary_sensor::BinarySensor *s) { this->connected_ = s; }
  void set_ac_switch(BluettiSwitch *s) {
    this->ac_switch_ = s;
    s->set_parent(this);
    s->set_kind(BluettiSwitch::AC_OUTPUT);
  }
  void set_dc_switch(BluettiSwitch *s) {
    this->dc_switch_ = s;
    s->set_parent(this);
    s->set_kind(BluettiSwitch::DC_OUTPUT);
  }
  void set_pause_switch(BluettiSwitch *s) {
    this->pause_switch_ = s;
    s->set_parent(this);
    s->set_kind(BluettiSwitch::PAUSE);
  }

  // Called by the switches.
  void switch_command(BluettiSwitch::Kind kind, bool state);
  void apply_pause_restore(bool paused);

  // SessionSink
  void session_write(const uint8_t *data, size_t len) override;
  void session_data(const uint8_t *data, size_t len) override;

 protected:
  struct Request {
    bool write;
    uint16_t address;
    uint16_t value;  // register value for writes
  };

  void on_connected_();
  void on_disconnected_();
  void on_services_found_();
  void on_notify_(const uint8_t *data, size_t len);
  void check_session_state_();
  void handshake_done_();
  void fail_connection_(const char *reason);
  void set_paused_(bool paused);

  void enqueue_poll_();
  void enqueue_(Request r, bool front = false);
  void pump_();
  void on_response_timeout_();
  void apply_read_(uint16_t address, uint16_t raw);
  void publish_unavailable_();
  void gatt_write_(const uint8_t *data, size_t len);

  bluetti::Session session_;
  std::deque<Request> queue_;
  bool pending_valid_{false};
  Request pending_{};

  uint32_t update_interval_ms_{10000};
  uint16_t notify_handle_{0};
  uint16_t write_handle_{0};
  esp_gatt_write_type_t write_type_{ESP_GATT_WRITE_TYPE_RSP};
  uint16_t mtu_{23};
  bool was_ready_{false};
  bool paused_{false};
  bool connection_up_{false};
  uint8_t consecutive_errors_{0};
  uint8_t failures_{0};

  sensor::Sensor *soc_{nullptr};
  sensor::Sensor *time_remaining_{nullptr};
  sensor::Sensor *ac_out_{nullptr};
  sensor::Sensor *dc_out_{nullptr};
  sensor::Sensor *ac_in_{nullptr};
  sensor::Sensor *dc_in_{nullptr};
  sensor::Sensor *ac_in_voltage_{nullptr};
  binary_sensor::BinarySensor *connected_{nullptr};
  BluettiSwitch *ac_switch_{nullptr};
  BluettiSwitch *dc_switch_{nullptr};
  BluettiSwitch *pause_switch_{nullptr};
};

}  // namespace esphome::bluetti_ble

#endif  // USE_ESP32
