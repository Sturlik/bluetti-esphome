#pragma once
// Modbus-style frames used by BLUETTI devices (slave 1, function 3 read, function 6 write,
// little-endian CRC16). No ESPHome includes.
#include <cstddef>
#include <cstdint>
#include <vector>

namespace bluetti {

uint16_t crc16_modbus(const uint8_t *data, size_t len);

// 8-byte frames.
std::vector<uint8_t> build_read(uint16_t address, uint16_t quantity);
std::vector<uint8_t> build_write(uint16_t address, uint16_t value);

enum class FrameStatus : uint8_t {
  OK,
  TOO_SHORT,
  BAD_CRC,
  EXCEPTION,       // Modbus exception response (function | 0x80)
  WRONG_FUNCTION,  // does not answer the request
  WRONG_SIZE,
  WRONG_ECHO,  // write echo differs from the request
};

// Validates a read response for `quantity` registers. On OK, `body` points into `resp` at the data bytes
// (2 * quantity big-endian bytes).
FrameStatus parse_read_response(const uint8_t *resp, size_t len, uint16_t quantity, const uint8_t **body);
// A write is answered with an echo of the request.
FrameStatus parse_write_response(const uint8_t *resp, size_t len, uint16_t address, uint16_t value);

inline uint16_t be16(const uint8_t *p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }

}  // namespace bluetti
