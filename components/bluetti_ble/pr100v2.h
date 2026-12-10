#pragma once
// PR100V2 register table and value conversions. Addresses from bluetti-bt-lib devices/pr100v2.py.
#include <cstdint>

namespace bluetti {
namespace pr100v2 {

constexpr uint16_t REG_SOC = 102;               // percent
constexpr uint16_t REG_TIME_REMAINING = 104;    // minutes
constexpr uint16_t REG_DC_OUTPUT_POWER = 140;   // W
constexpr uint16_t REG_AC_OUTPUT_POWER = 142;   // W
constexpr uint16_t REG_DC_INPUT_POWER = 144;    // W
constexpr uint16_t REG_AC_INPUT_POWER = 146;    // W
constexpr uint16_t REG_AC_INPUT_VOLTAGE = 1314; // raw / 10 = V
constexpr uint16_t REG_CTRL_AC = 2011;          // 0 or 1
constexpr uint16_t REG_CTRL_DC = 2012;          // 0 or 1; never written by this project

inline float voltage_from_raw(uint16_t raw) { return raw / 10.0f; }

}  // namespace pr100v2
}  // namespace bluetti
