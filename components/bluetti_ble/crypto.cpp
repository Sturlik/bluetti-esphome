#include "crypto.h"

#include <cstring>

#include <mbedtls/aes.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha256.h>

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

struct RngCtx {
  RandomFn fn;
};

int rng_cb(void *ctx, unsigned char *out, size_t len) {
  auto *c = static_cast<RngCtx *>(ctx);
  return (c != nullptr && c->fn != nullptr && c->fn(out, len)) ? 0 : -1;
}

// Loads a 64 byte X||Y into an ECP point.
bool read_point(const mbedtls_ecp_group *grp, mbedtls_ecp_point *pt, const uint8_t pub[64]) {
  uint8_t buf[65];
  buf[0] = 0x04;
  memcpy(buf + 1, pub, 64);
  return mbedtls_ecp_point_read_binary(grp, pt, buf, sizeof(buf)) == 0 && mbedtls_ecp_check_pubkey(grp, pt) == 0;
}

}  // namespace

void md5(const uint8_t *in, size_t len, uint8_t out[16]) { mbedtls_md5(in, len, out); }

static bool aes_cbc(bool encrypt, const uint8_t *key, size_t key_len, const uint8_t iv[16], const uint8_t *in,
                    uint8_t *out, size_t len) {
  if (len % AES_BLOCK != 0 || (key_len != 16 && key_len != 32))
    return false;
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  uint8_t iv_copy[16];
  memcpy(iv_copy, iv, 16);  // mbedTLS updates the IV in place
  int rc = encrypt ? mbedtls_aes_setkey_enc(&ctx, key, key_len * 8) : mbedtls_aes_setkey_dec(&ctx, key, key_len * 8);
  if (rc == 0)
    rc = mbedtls_aes_crypt_cbc(&ctx, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, len, iv_copy, in, out);
  mbedtls_aes_free(&ctx);
  return rc == 0;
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
  mbedtls_ecp_group grp;
  mbedtls_ecp_point q;
  mbedtls_mpi r, s;
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&q);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  uint8_t hash[32];
  mbedtls_sha256(msg, msg_len, hash, 0);

  bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 && read_point(&grp, &q, PUBLIC_KEY_K2) &&
            mbedtls_mpi_read_binary(&r, sig, 32) == 0 && mbedtls_mpi_read_binary(&s, sig + 32, 32) == 0 &&
            mbedtls_ecdsa_verify(&grp, hash, sizeof(hash), &q, &r, &s) == 0;

  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&r);
  mbedtls_ecp_point_free(&q);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

bool ecdsa_sign_l1(const uint8_t *msg, size_t msg_len, uint8_t sig_out[64], RandomFn rng) {
  mbedtls_ecp_group grp;
  mbedtls_mpi d, r, s;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  uint8_t hash[32];
  mbedtls_sha256(msg, msg_len, hash, 0);
  RngCtx rc{rng};

  bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
            mbedtls_mpi_read_binary(&d, PRIVATE_KEY_L1, 32) == 0 &&
            mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, sizeof(hash), rng_cb, &rc) == 0 &&
            mbedtls_mpi_write_binary(&r, sig_out, 32) == 0 && mbedtls_mpi_write_binary(&s, sig_out + 32, 32) == 0;

  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

bool ecdh_generate(uint8_t priv_out[32], uint8_t pub_out[64], RandomFn rng, const uint8_t *fixed_private) {
  mbedtls_ecp_group grp;
  mbedtls_ecp_point q;
  mbedtls_mpi d;
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&q);
  mbedtls_mpi_init(&d);
  RngCtx rc{rng};

  bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0;
  if (ok && fixed_private != nullptr) {
    ok = mbedtls_mpi_read_binary(&d, fixed_private, 32) == 0 &&
         mbedtls_ecp_mul(&grp, &q, &d, &grp.G, rng_cb, &rc) == 0;
  } else if (ok) {
    ok = mbedtls_ecdh_gen_public(&grp, &d, &q, rng_cb, &rc) == 0;
  }
  uint8_t buf[65];
  size_t olen = 0;
  ok = ok && mbedtls_mpi_write_binary(&d, priv_out, 32) == 0 &&
       mbedtls_ecp_point_write_binary(&grp, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, buf, sizeof(buf)) == 0 &&
       olen == 65;
  if (ok)
    memcpy(pub_out, buf + 1, 64);

  mbedtls_mpi_free(&d);
  mbedtls_ecp_point_free(&q);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

bool ecdh_shared(const uint8_t priv[32], const uint8_t peer_pub[64], uint8_t shared_out[32], RandomFn rng) {
  mbedtls_ecp_group grp;
  mbedtls_ecp_point qp;
  mbedtls_mpi d, z;
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&qp);
  mbedtls_mpi_init(&d);
  mbedtls_mpi_init(&z);
  RngCtx rc{rng};

  bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 && read_point(&grp, &qp, peer_pub) &&
            mbedtls_mpi_read_binary(&d, priv, 32) == 0 &&
            mbedtls_ecdh_compute_shared(&grp, &z, &qp, &d, rng_cb, &rc) == 0 &&
            mbedtls_mpi_write_binary(&z, shared_out, 32) == 0;

  mbedtls_mpi_free(&z);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_point_free(&qp);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

}  // namespace bluetti
