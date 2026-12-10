#include "session.h"

#include <algorithm>
#include <cstring>

namespace bluetti {

namespace {

const uint8_t LOCAL_AES_KEY[16] = {0x45, 0x9F, 0xC5, 0x35, 0x80, 0x89, 0x41, 0xF1,
                                   0x70, 0x91, 0xE0, 0x99, 0x3E, 0xE3, 0xE9, 0x3D};

constexpr uint8_t MSG_CHALLENGE = 1;
constexpr uint8_t MSG_CHALLENGE_ACCEPTED = 3;
constexpr uint8_t MSG_PEER_PUBKEY = 4;
constexpr uint8_t MSG_PUBKEY_ACCEPTED = 6;

uint16_t sum16(const uint8_t *p, size_t len) {
  uint32_t s = 0;
  for (size_t i = 0; i < len; i++)
    s += p[i];
  return static_cast<uint16_t>(s);
}

bool is_kex_magic(const uint8_t *p, size_t len) { return len >= 2 && p[0] == 0x2A && p[1] == 0x2A; }

// Appends "**" + body + checksum(body) to `out`.
void wrap_kex(const std::vector<uint8_t> &body, std::vector<uint8_t> &out) {
  out.clear();
  out.push_back(0x2A);
  out.push_back(0x2A);
  out.insert(out.end(), body.begin(), body.end());
  uint16_t c = sum16(body.data(), body.size());
  out.push_back(c >> 8);
  out.push_back(c & 0xFF);
}

}  // namespace

const char *session_error_str(SessionError e) {
  switch (e) {
    case SessionError::NONE:
      return "none";
    case SessionError::BAD_LENGTH:
      return "bad message length";
    case SessionError::BAD_CHECKSUM:
      return "bad checksum";
    case SessionError::DECRYPT_FAILED:
      return "decrypt failed";
    case SessionError::BAD_SIGNATURE:
      return "peer signature invalid";
    case SessionError::CRYPTO_FAILED:
      return "crypto operation failed";
    case SessionError::UNEXPECTED_MESSAGE:
      return "unexpected message";
    case SessionError::KEY_REJECTED:
      return "device rejected key";
  }
  return "?";
}

void Session::reset() {
  state_ = SessionState::WAIT_CHALLENGE;
  error_ = SessionError::NONE;
  have_unsecure_ = false;
  have_secure_ = false;
  memset(unsecure_iv_, 0, sizeof(unsecure_iv_));
  memset(unsecure_key_, 0, sizeof(unsecure_key_));
  memset(secure_key_, 0, sizeof(secure_key_));
  memset(peer_pub_, 0, sizeof(peer_pub_));
  memset(my_priv_, 0, sizeof(my_priv_));
  buffer_.clear();
}

void Session::fail_(SessionError e) {
  error_ = e;
  state_ = SessionState::FAILED;
  buffer_.clear();
}

void Session::on_notify(const uint8_t *data, size_t len) {
  if (state_ == SessionState::FAILED || len == 0)
    return;

  // Plain handshake messages ("**") arrive in a single notification and never mid-reassembly.
  if (buffer_.empty() && is_kex_magic(data, len)) {
    handle_plain_(data, len);
    return;
  }

  buffer_.insert(buffer_.end(), data, data + len);
  if (buffer_.size() > MAX_BUFFER) {
    fail_(SessionError::BAD_LENGTH);
    return;
  }

  while (buffer_.size() >= 2 && state_ != SessionState::FAILED) {
    if (!have_unsecure_) {
      // Encrypted data before the challenge: nothing we can decrypt.
      buffer_.clear();
      error_ = SessionError::UNEXPECTED_MESSAGE;
      return;
    }
    size_t expected = expected_encrypted_length_();
    if (expected == 0) {
      fail_(SessionError::BAD_LENGTH);
      return;
    }
    if (buffer_.size() < expected)
      return;  // wait for more fragments
    std::vector<uint8_t> msg(buffer_.begin(), buffer_.begin() + expected);
    buffer_.erase(buffer_.begin(), buffer_.begin() + expected);
    handle_encrypted_(msg.data(), msg.size());
  }
}

// Header is 2 bytes (length) while the unsecure key is used and 6 bytes (length + IV seed) with the secure key.
size_t Session::expected_encrypted_length_() const {
  size_t data_len = (static_cast<size_t>(buffer_[0]) << 8) | buffer_[1];
  if (data_len == 0 || data_len > MAX_BUFFER)
    return 0;
  size_t header = have_secure_ ? 6 : 2;
  size_t padded = ((data_len + AES_BLOCK - 1) / AES_BLOCK) * AES_BLOCK;
  return header + padded;
}

void Session::handle_plain_(const uint8_t *msg, size_t len) {
  // "**" body checksum(2). Body is type, length, data...
  if (len < 6) {
    fail_(SessionError::BAD_LENGTH);
    return;
  }
  const uint8_t *body = msg + 2;
  size_t body_len = len - 4;
  uint16_t expect = sum16(body, body_len);
  if (msg[len - 2] != (expect >> 8) || msg[len - 1] != (expect & 0xFF))
    checksum_errors_++;
  handle_kex_message_(msg, len);
}

void Session::handle_kex_message_(const uint8_t *plain, size_t len) {
  if (len < 6) {
    fail_(SessionError::BAD_LENGTH);
    return;
  }
  uint8_t type = plain[2];
  last_kex_type_ = type;
  last_kex_state_ = state_;
  const uint8_t *data = plain + 4;
  size_t data_len = len - 6;
  switch (type) {
    case MSG_CHALLENGE:
      on_challenge_(data, data_len);
      break;
    case MSG_CHALLENGE_ACCEPTED:
      break;
    case MSG_PEER_PUBKEY:
      on_peer_pubkey_(data, data_len);
      break;
    case MSG_PUBKEY_ACCEPTED:
      on_key_accepted_(data, data_len);
      break;
    default:
      break;
  }
}

void Session::on_challenge_(const uint8_t *data, size_t len) {
  if (len != 4) {
    fail_(SessionError::BAD_LENGTH);
    return;
  }
  // A new challenge restarts the handshake.
  have_secure_ = false;
  uint8_t reversed[4] = {data[3], data[2], data[1], data[0]};
  md5(reversed, sizeof(reversed), unsecure_iv_);
  for (int i = 0; i < 16; i++)
    unsecure_key_[i] = unsecure_iv_[i] ^ LOCAL_AES_KEY[i];
  have_unsecure_ = true;

  std::vector<uint8_t> body = {0x02, 0x04};
  body.insert(body.end(), unsecure_iv_ + 8, unsecure_iv_ + 12);
  std::vector<uint8_t> msg;
  wrap_kex(body, msg);
  state_ = SessionState::WAIT_PEER_KEY;
  sink_->session_write(msg.data(), msg.size());
}

void Session::on_peer_pubkey_(const uint8_t *data, size_t len) {
  // The PR100V2 sends its key message twice (identical bytes). Answer only the first one.
  if (state_ == SessionState::WAIT_KEY_ACCEPT && len == 128 && memcmp(data, peer_pub_, 64) == 0) {
    duplicate_peer_keys_++;
    return;
  }
  if (state_ != SessionState::WAIT_PEER_KEY) {
    fail_(SessionError::UNEXPECTED_MESSAGE);
    return;
  }
  if (len != 128) {
    fail_(SessionError::BAD_LENGTH);
    return;
  }
  // Signature covers public key (64) followed by the unsecure IV (16).
  uint8_t signed_data[80];
  memcpy(signed_data, data, 64);
  memcpy(signed_data + 64, unsecure_iv_, 16);
  if (!ecdsa_verify_k2(signed_data, sizeof(signed_data), data + 64)) {
    fail_(SessionError::BAD_SIGNATURE);
    return;
  }
  memcpy(peer_pub_, data, 64);

  uint8_t my_pub[64];
  if (!ecdh_generate(my_priv_, my_pub, rng_, have_test_priv_ ? test_priv_ : nullptr)) {
    fail_(SessionError::CRYPTO_FAILED);
    return;
  }
  uint8_t to_sign[80];
  memcpy(to_sign, my_pub, 64);
  memcpy(to_sign + 64, unsecure_iv_, 16);
  uint8_t sig[64];
  if (!ecdsa_sign_l1(to_sign, sizeof(to_sign), sig, rng_)) {
    fail_(SessionError::CRYPTO_FAILED);
    return;
  }

  std::vector<uint8_t> body = {0x05, 0x80};
  body.insert(body.end(), my_pub, my_pub + 64);
  body.insert(body.end(), sig, sig + 64);
  std::vector<uint8_t> plain, out;
  wrap_kex(body, plain);
  if (!encrypt_(plain.data(), plain.size(), unsecure_key_, 16, false, out)) {
    fail_(SessionError::CRYPTO_FAILED);
    return;
  }
  state_ = SessionState::WAIT_KEY_ACCEPT;
  sink_->session_write(out.data(), out.size());
}

void Session::on_key_accepted_(const uint8_t *data, size_t len) {
  if (state_ != SessionState::WAIT_KEY_ACCEPT) {
    fail_(SessionError::UNEXPECTED_MESSAGE);
    return;
  }
  if (len != 1 || data[0] != 0) {
    fail_(len != 1 ? SessionError::BAD_LENGTH : SessionError::KEY_REJECTED);
    return;
  }
  if (!ecdh_shared(my_priv_, peer_pub_, secure_key_, rng_)) {
    fail_(SessionError::CRYPTO_FAILED);
    return;
  }
  memset(my_priv_, 0, sizeof(my_priv_));
  have_secure_ = true;
  state_ = SessionState::READY;
}

bool Session::decrypt_(const uint8_t *msg, size_t len, std::vector<uint8_t> &plain) {
  size_t data_len = (static_cast<size_t>(msg[0]) << 8) | msg[1];
  const uint8_t *key;
  size_t key_len;
  uint8_t iv[16];
  size_t header;
  if (have_secure_) {
    key = secure_key_;
    key_len = 32;
    md5(msg + 2, 4, iv);
    header = 6;
  } else {
    key = unsecure_key_;
    key_len = 16;
    memcpy(iv, unsecure_iv_, 16);
    header = 2;
  }
  if (len < header)
    return false;
  size_t enc_len = len - header;
  if (enc_len == 0 || enc_len % AES_BLOCK != 0)
    return false;
  plain.resize(enc_len);
  if (!aes_cbc_decrypt(key, key_len, iv, msg + header, plain.data(), enc_len))
    return false;
  if (data_len > enc_len)
    return false;
  plain.resize(data_len);
  return true;
}

void Session::handle_encrypted_(const uint8_t *msg, size_t len) {
  std::vector<uint8_t> plain;
  if (!decrypt_(msg, len, plain)) {
    fail_(SessionError::DECRYPT_FAILED);
    return;
  }
  if (is_kex_magic(plain.data(), plain.size())) {
    handle_kex_message_(plain.data(), plain.size());
    return;
  }
  if (state_ == SessionState::READY)
    sink_->session_data(plain.data(), plain.size());
}

bool Session::encrypt_(const uint8_t *plain, size_t len, const uint8_t *key, size_t key_len, bool with_seed,
                       std::vector<uint8_t> &out) {
  uint8_t iv[16];
  out.clear();
  out.push_back(static_cast<uint8_t>(len >> 8));
  out.push_back(static_cast<uint8_t>(len & 0xFF));
  if (with_seed) {
    uint8_t seed[4];
    if (!rng_(seed, sizeof(seed)))
      return false;
    md5(seed, sizeof(seed), iv);
    out.insert(out.end(), seed, seed + 4);
  } else {
    memcpy(iv, unsecure_iv_, 16);
  }
  size_t padded = ((len + AES_BLOCK - 1) / AES_BLOCK) * AES_BLOCK;
  std::vector<uint8_t> in(padded, 0);
  memcpy(in.data(), plain, len);
  size_t header = out.size();
  out.resize(header + padded);
  return aes_cbc_encrypt(key, key_len, iv, in.data(), out.data() + header, padded);
}

bool Session::encrypt_command(const uint8_t *plain, size_t len, std::vector<uint8_t> &out) {
  if (!ready())
    return false;
  return encrypt_(plain, len, secure_key_, 32, true, out);
}

}  // namespace bluetti
