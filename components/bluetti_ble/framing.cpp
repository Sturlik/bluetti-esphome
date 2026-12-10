#include "framing.h"

namespace bluetti {

uint16_t crc16_modbus(const uint8_t *data, size_t len) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int b = 0; b < 8; b++)
      crc = (crc & 1) ? static_cast<uint16_t>((crc >> 1) ^ 0xA001) : static_cast<uint16_t>(crc >> 1);
  }
  return crc;
}

static std::vector<uint8_t> build(uint8_t function, uint16_t a, uint16_t b) {
  std::vector<uint8_t> f = {0x01, function, static_cast<uint8_t>(a >> 8), static_cast<uint8_t>(a),
                            static_cast<uint8_t>(b >> 8), static_cast<uint8_t>(b)};
  uint16_t crc = crc16_modbus(f.data(), f.size());
  f.push_back(crc & 0xFF);
  f.push_back(crc >> 8);
  return f;
}

std::vector<uint8_t> build_read(uint16_t address, uint16_t quantity) { return build(0x03, address, quantity); }
std::vector<uint8_t> build_write(uint16_t address, uint16_t value) { return build(0x06, address, value); }

static bool crc_ok(const uint8_t *resp, size_t len) {
  uint16_t crc = crc16_modbus(resp, len - 2);
  return resp[len - 2] == (crc & 0xFF) && resp[len - 1] == (crc >> 8);
}

FrameStatus parse_read_response(const uint8_t *resp, size_t len, uint16_t quantity, const uint8_t **body) {
  if (len < 5)
    return FrameStatus::TOO_SHORT;
  if (!crc_ok(resp, len))
    return FrameStatus::BAD_CRC;
  if (resp[1] == 0x83)
    return FrameStatus::EXCEPTION;
  if (resp[1] != 0x03)
    return FrameStatus::WRONG_FUNCTION;
  if (resp[2] != 2 * quantity || len != static_cast<size_t>(2 * quantity + 5))
    return FrameStatus::WRONG_SIZE;
  *body = resp + 3;
  return FrameStatus::OK;
}

FrameStatus parse_write_response(const uint8_t *resp, size_t len, uint16_t address, uint16_t value) {
  if (len < 5)
    return FrameStatus::TOO_SHORT;
  if (!crc_ok(resp, len))
    return FrameStatus::BAD_CRC;
  if (resp[1] == 0x86)
    return FrameStatus::EXCEPTION;
  if (resp[1] != 0x06)
    return FrameStatus::WRONG_FUNCTION;
  if (len != 8)
    return FrameStatus::WRONG_SIZE;
  if (be16(resp + 2) != address || be16(resp + 4) != value)
    return FrameStatus::WRONG_ECHO;
  return FrameStatus::OK;
}

}  // namespace bluetti
