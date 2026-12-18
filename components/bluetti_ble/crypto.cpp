#include "crypto.h"

#include <cstring>

#include <psa/crypto.h>

// mbedTLS 4 (ESP-IDF 6) keeps the legacy mbedtls_* crypto headers private, so this file uses the PSA Crypto API.
// PSA draws its own random numbers, so the RandomFn arguments in crypto.h are accepted and not used.

namespace bluetti {

namespace {

// Static keys from the BLUETTI protocol (same values as bluetti-bt-lib encryption.py).
const uint8_t PRIVATE_KEY_L1[32] = {0x4F, 0x19, 0xA1, 0x6E, 0x3E, 0x87, 0xBD, 0xD9, 0xBD, 0x24, 0xD3,
                                    0xE5, 0x49, 0x5B, 0x88, 0x04, 0x15, 0x11, 0x94, 0x3C, 0xBC, 0x8B,
                                    0x96, 0x9A, 0xDE, 0x96, 0x41, 0xD0, 0xF5, 0x6A, 0xF3, 0x37};
// Uncompressed X||Y of PUBLIC_KEY_K2 (the DER prefix is dropped).
const uint8_t PUBLIC_KEY_K2[64] = {0xA7, 0x3A, 0xBF, 0x5D, 0x22, 0x32, 0xC8, 0xC1, 0xC7, 0x2E, 0x68, 0x30, 0x43,
                                   0x43, 0xC2, 0x72, 0x49, 0x5E, 0x3A, 0x8F, 0xD6, 0xF3, 0x0E, 0xA9, 0x6D, 0xE2,
                                   0xF4, 0xB3, 0xCE, 0x60, 0xB2, 0x51, 0xEE, 0x21, 0xAC, 0x66, 0x7C, 0xF8, 0xA7,
                                   0x1E, 0x18, 0xB4, 0x6B, 0x66, 0x4E, 0xAE, 0xFF, 0xE3, 0xC4, 0x89, 0xF2, 0x4F,
                                   0x69, 0x5B, 0x64, 0x11, 0xDB, 0x7E, 0x22, 0xCC, 0xC8, 0x5A, 0x85, 0x94};

bool psa_ready() { return psa_crypto_init() == PSA_SUCCESS; }

// 64 byte X||Y to the 65 byte uncompressed point PSA expects.
void to_uncompressed(const uint8_t pub[64], uint8_t out[65]) {
  out[0] = 0x04;
  memcpy(out + 1, pub, 64);
}

// Imports a P-256 key. Returns 0 on failure.
psa_key_id_t import_p256(psa_key_type_t type, psa_key_usage_t usage, psa_algorithm_t alg, const uint8_t *data,
                         size_t len) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, type);
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, usage);
  psa_set_key_algorithm(&attr, alg);
  psa_key_id_t id = 0;
  if (psa_import_key(&attr, data, len, &id) != PSA_SUCCESS)
    return 0;
  return id;
}

}  // namespace

void md5(const uint8_t *in, size_t len, uint8_t out[16]) {
  size_t olen = 0;
  if (!psa_ready() || psa_hash_compute(PSA_ALG_MD5, in, len, out, 16, &olen) != PSA_SUCCESS || olen != 16)
    memset(out, 0, 16);
}

static bool aes_cbc(bool encrypt, const uint8_t *key, size_t key_len, const uint8_t iv[16], const uint8_t *in,
                    uint8_t *out, size_t len) {
  if (len % AES_BLOCK != 0 || (key_len != 16 && key_len != 32) || len == 0 || !psa_ready())
    return false;
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, key_len * 8);
  psa_set_key_usage_flags(&attr, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);
  psa_key_id_t id = 0;
  if (psa_import_key(&attr, key, key_len, &id) != PSA_SUCCESS)
    return false;

  psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
  psa_status_t st = encrypt ? psa_cipher_encrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING)
                            : psa_cipher_decrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING);
  size_t n1 = 0, n2 = 0;
  if (st == PSA_SUCCESS)
    st = psa_cipher_set_iv(&op, iv, 16);
  if (st == PSA_SUCCESS)
    st = psa_cipher_update(&op, in, len, out, len, &n1);
  if (st == PSA_SUCCESS)
    st = psa_cipher_finish(&op, out + n1, len - n1, &n2);
  if (st != PSA_SUCCESS)
    psa_cipher_abort(&op);
  psa_destroy_key(id);
  return st == PSA_SUCCESS && n1 + n2 == len;
}

bool aes_cbc_encrypt(const uint8_t *key, size_t key_len, const uint8_t iv[16], const uint8_t *in, uint8_t *out,
                     size_t len) {
  return aes_cbc(true, key, key_len, iv, in, out, len);
}

bool aes_cbc_decrypt(const uint8_t *key, size_t key_len, const uint8_t iv[16], const uint8_t *in, uint8_t *out,
                     size_t len) {
  return aes_cbc(false, key, key_len, iv, in, out, len);
}

bool ecdsa_verify_k2(const uint8_t *msg, size_t msg_len, const uint8_t sig[64]) {
  if (!psa_ready())
    return false;
  uint8_t pub[65];
  to_uncompressed(PUBLIC_KEY_K2, pub);
  const psa_algorithm_t alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
  psa_key_id_t id = import_p256(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_VERIFY_MESSAGE, alg,
                                pub, sizeof(pub));
  if (id == 0)
    return false;
  // PSA takes ECDSA signatures as raw r||s, the format this protocol uses.
  psa_status_t st = psa_verify_message(id, alg, msg, msg_len, sig, 64);
  psa_destroy_key(id);
  return st == PSA_SUCCESS;
}

bool ecdsa_sign_l1(const uint8_t *msg, size_t msg_len, uint8_t sig_out[64], RandomFn rng) {
  (void) rng;
  if (!psa_ready())
    return false;
  const psa_algorithm_t alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
  psa_key_id_t id = import_p256(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_SIGN_MESSAGE, alg,
                                PRIVATE_KEY_L1, sizeof(PRIVATE_KEY_L1));
  if (id == 0)
    return false;
  size_t olen = 0;
  psa_status_t st = psa_sign_message(id, alg, msg, msg_len, sig_out, 64, &olen);
  psa_destroy_key(id);
  return st == PSA_SUCCESS && olen == 64;
}

bool ecdh_generate(uint8_t priv_out[32], uint8_t pub_out[64], RandomFn rng, const uint8_t *fixed_private) {
  (void) rng;
  if (!psa_ready())
    return false;
  psa_key_id_t id = 0;
  // Exportable, so the session can hold the private key as bytes between the two handshake steps.
  const psa_key_usage_t usage = PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_DERIVE;
  if (fixed_private != nullptr) {
    id = import_p256(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), usage, PSA_ALG_ECDH, fixed_private, 32);
    if (id == 0)
      return false;
  } else {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    if (psa_generate_key(&attr, &id) != PSA_SUCCESS)
      return false;
  }
  uint8_t pub[65];
  size_t plen = 0, dlen = 0;
  bool ok = psa_export_public_key(id, pub, sizeof(pub), &plen) == PSA_SUCCESS && plen == 65 && pub[0] == 0x04 &&
            psa_export_key(id, priv_out, 32, &dlen) == PSA_SUCCESS && dlen == 32;
  if (ok)
    memcpy(pub_out, pub + 1, 64);
  psa_destroy_key(id);
  return ok;
}

bool ecdh_shared(const uint8_t priv[32], const uint8_t peer_pub[64], uint8_t shared_out[32], RandomFn rng) {
  (void) rng;
  if (!psa_ready())
    return false;
  psa_key_id_t id =
      import_p256(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, priv, 32);
  if (id == 0)
    return false;
  uint8_t pub[65];
  to_uncompressed(peer_pub, pub);
  size_t olen = 0;
  // Raw agreement returns the 32 byte x coordinate, the same value mbedtls_ecdh_compute_shared gave.
  psa_status_t st = psa_raw_key_agreement(PSA_ALG_ECDH, id, pub, sizeof(pub), shared_out, 32, &olen);
  psa_destroy_key(id);
  return st == PSA_SUCCESS && olen == 32;
}

}  // namespace bluetti
