/* Internal helpers shared by kem_auth.c, baseline_sig.c and handshake.c. */
#ifndef PQCW_HS_INTERNAL_H
#define PQCW_HS_INTERNAL_H

#include "handshake.h"

/* ctx = label(4) || suite(1) || epoch(2) || id_I(2) || id_R(2)
 *       || H(pk_I)(32) || H(pk_R)(32) || D_Pi(32)                      */
#define PQCW_CTX_LEN (4u + 1u + 2u + 2u + 2u + 3u * PQCW_HASH_LEN)

/* Common M1 prefix: hdr | id_I | offer | n_I */
#define PQCW_M1_PREFIX (PQCW_HDR_LEN + PQCW_ID_LEN + 1u + PQCW_NONCE_LEN)

void pqcw_hs_build_ctx(const pqcw_hs_t *hs, const char label[4], uint8_t out[PQCW_CTX_LEN]);

/* out = HKDF-Expand(prk, label || ctx || th, outlen) */
void pqcw_hs_expand(const pqcw_hs_t *hs, const char *label, const uint8_t ctx[PQCW_CTX_LEN],
                    const uint8_t th[PQCW_HASH_LEN], uint8_t *out, size_t outlen);

/* tag = HMAC-SHA-256(key, th)[0..16) */
void pqcw_hs_tag(uint8_t tag[PQCW_TAG_LEN], const uint8_t key[PQCW_HASH_LEN],
                 const uint8_t th[PQCW_HASH_LEN]);

/* Derives k_ir || k_ri from prk, ctx and th3. */
void pqcw_hs_session_keys(pqcw_hs_t *hs, const uint8_t ctx[PQCW_CTX_LEN]);

void pqcw_hs_fail(pqcw_hs_t *hs);

/* Computes H(pk_I) and H(pk_R) once peer_pk is known. */
void pqcw_hs_hash_identities(pqcw_hs_t *hs);

/* Protocol-specific steps. */
int pqcw_ka_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen);
int pqcw_ka_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                  size_t *outlen);
int pqcw_ka_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                  size_t *outlen);
int pqcw_ka_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len);

int pqcw_sig_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen);
int pqcw_sig_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen);
int pqcw_sig_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen);
int pqcw_sig_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len);

int pqcw_cls_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen);
int pqcw_cls_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen);
int pqcw_cls_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen);
int pqcw_cls_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len);

int pqcw_hyb_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen);
int pqcw_hyb_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen);
int pqcw_hyb_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen);
int pqcw_hyb_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len);

/* Writes the common M1 prefix and generates n_I and the ephemeral key pair
   (pk_e is written right after the prefix). Returns bytes written or 0. */
size_t pqcw_hs_m1_common(pqcw_hs_t *hs, uint8_t type, uint8_t *out, size_t cap);

/* Validates the common M1 prefix at the responder and selects the peer.
   Returns PQCW_HS_SEND to continue, PQCW_HS_REJECT if a REJECT was written
   to out, or an error. */
int pqcw_hs_m1_check(pqcw_hs_t *hs, uint8_t type, const uint8_t *in, size_t len,
                     uint8_t *out, size_t cap, size_t *outlen);

#endif /* PQCW_HS_INTERNAL_H */
