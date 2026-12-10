#pragma once
// Encrypted BLUETTI session: handshake state machine, fragment reassembly, encrypt/decrypt.
// No ESPHome includes.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "crypto.h"

namespace bluetti {

class SessionSink {
 public:
  virtual ~SessionSink() = default;
  // Bytes to write to the device's write characteristic (FF02). May be longer than the MTU.
  virtual void session_write(const uint8_t *data, size_t len) = 0;
  // A decrypted Modbus response frame.
  virtual void session_data(const uint8_t *data, size_t len) = 0;
};

enum class SessionState : uint8_t {
  WAIT_CHALLENGE,    // waiting for the device's challenge
  WAIT_PEER_KEY,     // challenge answered, waiting for the device's public key
  WAIT_KEY_ACCEPT,   // our public key sent, waiting for confirmation
  READY,
  FAILED,
};

enum class SessionError : uint8_t {
  NONE,
  BAD_LENGTH,
  BAD_CHECKSUM,
  DECRYPT_FAILED,
  BAD_SIGNATURE,
  CRYPTO_FAILED,
  UNEXPECTED_MESSAGE,
  KEY_REJECTED,
};

const char *session_error_str(SessionError e);

class Session {
 public:
  Session(SessionSink *sink, RandomFn rng) : sink_(sink), rng_(rng) {}

  // Drops all keys and buffers, back to WAIT_CHALLENGE. Call on every (re)connect.
  void reset();

  // Feed one BLE notification from FF01.
  void on_notify(const uint8_t *data, size_t len);

  bool ready() const { return state_ == SessionState::READY; }
  SessionState state() const { return state_; }
  SessionError error() const { return error_; }

  // Encrypts a Modbus frame with the secure key. Returns false unless READY.
  bool encrypt_command(const uint8_t *plain, size_t len, std::vector<uint8_t> &out);

  // Test hook: use a fixed ephemeral private key instead of a random one.
  void set_test_ephemeral_key(const uint8_t priv[32]) {
    memcpy(test_priv_, priv, 32);
    have_test_priv_ = true;
  }
  // Number of kex messages seen with a wrong checksum (logged by the caller, not fatal).
  uint32_t checksum_errors() const { return checksum_errors_; }
  // Debug: type byte of the last handshake message and the state when it arrived.
  uint8_t last_kex_type() const { return last_kex_type_; }
  SessionState last_kex_state() const { return last_kex_state_; }
  const uint8_t *secure_key() const { return secure_key_; }

  // Maximum reassembly buffer size.
  static constexpr size_t MAX_BUFFER = 1024;

 private:
  void fail_(SessionError e);
  void handle_plain_(const uint8_t *msg, size_t len);
  void handle_encrypted_(const uint8_t *msg, size_t len);
  void handle_kex_message_(const uint8_t *plain, size_t len);
  void on_challenge_(const uint8_t *data, size_t len);
  void on_peer_pubkey_(const uint8_t *data, size_t len);
  void on_key_accepted_(const uint8_t *data, size_t len);
  size_t expected_encrypted_length_() const;
  bool decrypt_(const uint8_t *msg, size_t len, std::vector<uint8_t> &plain);
  bool encrypt_(const uint8_t *plain, size_t len, const uint8_t *key, size_t key_len, bool with_seed,
                std::vector<uint8_t> &out);

  SessionSink *sink_;
  RandomFn rng_;
  SessionState state_{SessionState::WAIT_CHALLENGE};
  SessionError error_{SessionError::NONE};

  bool have_unsecure_{false};
  uint8_t unsecure_iv_[16]{};
  uint8_t unsecure_key_[16]{};
  bool have_secure_{false};
  uint8_t secure_key_[32]{};
  uint8_t peer_pub_[64]{};
  uint8_t my_priv_[32]{};
  bool have_test_priv_{false};
  uint8_t test_priv_[32]{};

  uint32_t checksum_errors_{0};
  uint32_t duplicate_peer_keys_{0};
  uint8_t last_kex_type_{0};
  SessionState last_kex_state_{SessionState::WAIT_CHALLENGE};
  std::vector<uint8_t> buffer_;
};

}  // namespace bluetti
