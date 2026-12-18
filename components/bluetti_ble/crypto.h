#pragma once
// Crypto primitives for the BLUETTI BLE handshake. Wraps the PSA Crypto API (mbedTLS 4). No ESPHome includes.
#include <cstddef>
#include <cstdint>

namespace bluetti {

// Fills `len` bytes with random data. Returns false on failure.
using RandomFn = bool (*)(uint8_t *out, size_t len);

constexpr size_t AES_BLOCK = 16;

void md5(const uint8_t *in, size_t len, uint8_t out[16]);

// AES-CBC without padding. `len` must be a multiple of 16. `key_len` is 16 or 32.
bool aes_cbc_encrypt(const uint8_t *key, size_t key_len, const uint8_t iv[16], const uint8_t *in, uint8_t *out,
                     size_t len);
bool aes_cbc_decrypt(const uint8_t *key, size_t key_len, const uint8_t iv[16], const uint8_t *in, uint8_t *out,
                     size_t len);

// ECDSA P-256 over SHA-256, signature as raw r||s (64 bytes).
// Verify with the well-known device key K2 over `msg`.
bool ecdsa_verify_k2(const uint8_t *msg, size_t msg_len, const uint8_t sig[64]);
// Sign with the well-known client key L1.
bool ecdsa_sign_l1(const uint8_t *msg, size_t msg_len, uint8_t sig_out[64], RandomFn rng);

// Ephemeral P-256 key pair and ECDH. Public keys are 64 bytes (X||Y, no 0x04 prefix).
// `fixed_private` (32 bytes, may be null) injects the private key for tests.
bool ecdh_generate(uint8_t priv_out[32], uint8_t pub_out[64], RandomFn rng, const uint8_t *fixed_private = nullptr);
bool ecdh_shared(const uint8_t priv[32], const uint8_t peer_pub[64], uint8_t shared_out[32], RandomFn rng);

}  // namespace bluetti
