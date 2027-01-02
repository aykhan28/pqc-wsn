/*
 * Classical baseline: ephemeral X25519 (RFC 7748) + Ed25519 (RFC 8032)
 * signatures in a SIGMA-I flow (docs/ARCHITECTURE.md, Section 1.7.1).
 *
 *   M1 CLS_INIT : hdr(6) | id_I(2) | offer(1) | n_I(16) | pk_xI(32)        = 57 B
 *   M2 CLS_RESP : hdr(6) | n_R(16) | pk_xR(32) | sig_R(64) | tag_R(16)     = 134 B
 *   M3 CLS_FIN  : hdr(6) | sig_I(64) | tag_I(16)                           = 86 B
 *
 *   TH2s = H(M1 || hdr | n_R | pk_xR)        sig_R = Ed25519("SIG R" || ctx || TH2s)
 *   TH2  = H(M1 || hdr | n_R | pk_xR | sig_R), tag_R = HMAC(kc_R, TH2)[0..16)
 *   TH3  = H(M1 || M2)                       sig_I = Ed25519("SIG I" || ctx || TH3)
 *   PRK  = HKDF-Extract(n_I || n_R, ss_x)    tag_I = HMAC(kc_I, TH3)[0..16)
 */
#include <string.h>

#include "drbg.h"
#include "hs_internal.h"

static const char CTX_LABEL[4] = { 'C', 'L', 'S', '1' };
#define SIGNED_LEN (5u + PQCW_CTX_LEN + PQCW_HASH_LEN)

static void derive_prk(pqcw_hs_t *hs) {
  uint8_t salt[2 * PQCW_NONCE_LEN];
  pqcw_iov_t ikm = { hs->ss_e, PQCW_X25519_SS_LEN };
  memcpy(salt, hs->n_i, PQCW_NONCE_LEN);
  memcpy(salt + PQCW_NONCE_LEN, hs->n_r, PQCW_NONCE_LEN);
  pqcw_hkdf_extract(hs->prk, salt, sizeof(salt), &ikm, 1);
}

static void signed_input(uint8_t m[SIGNED_LEN], const char label[5],
                         const uint8_t ctx[PQCW_CTX_LEN], const uint8_t th[PQCW_HASH_LEN]) {
  memcpy(m, label, 5);
  memcpy(m + 5, ctx, PQCW_CTX_LEN);
  memcpy(m + 5 + PQCW_CTX_LEN, th, PQCW_HASH_LEN);
}

int pqcw_cls_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen) {
  pqcw_hdr_t h;
  size_t m1len = PQCW_M1_PREFIX + PQCW_X25519_PK_LEN;

  if(cap < m1len) {
    return PQCW_HS_ERR_BUF;
  }
  h.type = PQCW_T_CLS_INIT;
  h.level = PQCW_L512;
  h.static_level = PQCW_L512;
  h.session_id = hs->session_id;
  h.epoch = hs->cfg.policy->epoch;
  pqcw_hdr_write(out, &h);
  hs->suite = out[1];
  pqcw_put16(out + PQCW_HDR_LEN, hs->cfg.self_id);
  out[PQCW_HDR_LEN + PQCW_ID_LEN] = hs->offer;
  PQCLEAN_randombytes(hs->n_i, PQCW_NONCE_LEN);
  memcpy(out + PQCW_HDR_LEN + PQCW_ID_LEN + 1u, hs->n_i, PQCW_NONCE_LEN);
  if(pqcw_x25519_keypair(out + PQCW_M1_PREFIX, hs->sk_x) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  *outlen = m1len;
  return PQCW_HS_SEND;
}

int pqcw_cls_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen) {
  pqcw_hdr_t h;
  size_t off;
  size_t m2len = PQCW_HDR_LEN + PQCW_NONCE_LEN + PQCW_X25519_PK_LEN +
                 PQCW_ED25519_SIG_LEN + PQCW_TAG_LEN;
  uint8_t sk_x_r[PQCW_X25519_SK_LEN];
  uint8_t ctx[PQCW_CTX_LEN], th[PQCW_HASH_LEN], kc_r[PQCW_HASH_LEN], m[SIGNED_LEN];
  int r;

  r = pqcw_hs_m1_check(hs, PQCW_T_CLS_INIT, in, len, out, cap, outlen);
  if(r != PQCW_HS_SEND) {
    return r;
  }
  if(pqcw_hdr_read(in, len, &h) != 0) {
    return PQCW_HS_ERR_PARSE;
  }
  if(h.level != PQCW_L512 || h.static_level != PQCW_L512 ||
     len != PQCW_M1_PREFIX + PQCW_X25519_PK_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  if(cap < m2len) {
    return PQCW_HS_ERR_BUF;
  }
  pqcw_hs_hash_identities(hs);

  h.type = PQCW_T_CLS_RESP;
  pqcw_hdr_write(out, &h);
  PQCLEAN_randombytes(hs->n_r, PQCW_NONCE_LEN);
  memcpy(out + PQCW_HDR_LEN, hs->n_r, PQCW_NONCE_LEN);
  off = PQCW_HDR_LEN + PQCW_NONCE_LEN;

  if(pqcw_x25519_keypair(out + off, sk_x_r) != 0) {
    pqcw_wipe(sk_x_r, sizeof(sk_x_r));
    return PQCW_HS_ERR_CRYPTO;
  }
  r = pqcw_x25519_dh(hs->ss_e, sk_x_r, in + PQCW_M1_PREFIX);
  pqcw_wipe(sk_x_r, sizeof(sk_x_r));
  if(r != 0) {
    return PQCW_HS_ERR_AUTH;
  }
  off += PQCW_X25519_PK_LEN;

  pqcw_sha256_init(&hs->transcript);
  pqcw_sha256_update(&hs->transcript, in, len);
  pqcw_sha256_update(&hs->transcript, out, off);
  pqcw_sha256_peek(&hs->transcript, th); /* TH2s */

  derive_prk(hs);
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  signed_input(m, "SIG R", ctx, th);
  if(pqcw_ed25519_sign(out + off, m, sizeof(m), hs->cfg.own_sk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  pqcw_sha256_update(&hs->transcript, out + off, PQCW_ED25519_SIG_LEN);
  off += PQCW_ED25519_SIG_LEN;
  pqcw_sha256_peek(&hs->transcript, th); /* TH2 */

  pqcw_hs_expand(hs, "conf R", ctx, th, kc_r, sizeof(kc_r));
  pqcw_hs_tag(out + off, kc_r, th);
  pqcw_sha256_update(&hs->transcript, out + off, PQCW_TAG_LEN);
  pqcw_sha256_final(&hs->transcript, hs->th3);
  pqcw_hs_expand(hs, "conf I", ctx, hs->th3, hs->kc_i, sizeof(hs->kc_i));
  pqcw_hs_session_keys(hs, ctx);

  pqcw_wipe(kc_r, sizeof(kc_r));
  *outlen = m2len;
  return PQCW_HS_SEND;
}

int pqcw_cls_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen) {
  size_t pre = PQCW_HDR_LEN + PQCW_NONCE_LEN + PQCW_X25519_PK_LEN;
  size_t m3len = PQCW_HDR_LEN + PQCW_ED25519_SIG_LEN + PQCW_TAG_LEN;
  const uint8_t *pk_x_r, *sig_r, *tag_r;
  uint8_t ctx[PQCW_CTX_LEN], th[PQCW_HASH_LEN], kc_r[PQCW_HASH_LEN], tag[PQCW_TAG_LEN];
  uint8_t m[SIGNED_LEN];
  pqcw_hdr_t h;
  int ok;

  if(len != pre + PQCW_ED25519_SIG_LEN + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  if(cap < m3len) {
    return PQCW_HS_ERR_BUF;
  }
  memcpy(hs->n_r, in + PQCW_HDR_LEN, PQCW_NONCE_LEN);
  pk_x_r = in + PQCW_HDR_LEN + PQCW_NONCE_LEN;
  sig_r = in + pre;
  tag_r = sig_r + PQCW_ED25519_SIG_LEN;

  if(pqcw_x25519_dh(hs->ss_e, hs->sk_x, pk_x_r) != 0) {
    return PQCW_HS_ERR_AUTH;
  }

  pqcw_sha256_update(&hs->transcript, in, pre);
  pqcw_sha256_peek(&hs->transcript, th); /* TH2s */
  derive_prk(hs);
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  signed_input(m, "SIG R", ctx, th);
  if(pqcw_ed25519_verify(sig_r, m, sizeof(m), hs->peer_pk) != 0) {
    return PQCW_HS_ERR_AUTH;
  }
  pqcw_sha256_update(&hs->transcript, sig_r, PQCW_ED25519_SIG_LEN);
  pqcw_sha256_peek(&hs->transcript, th); /* TH2 */
  pqcw_hs_expand(hs, "conf R", ctx, th, kc_r, sizeof(kc_r));
  pqcw_hs_tag(tag, kc_r, th);
  ok = pqcw_ct_memcmp(tag, tag_r, PQCW_TAG_LEN) == 0;
  pqcw_wipe(kc_r, sizeof(kc_r));
  if(!ok) {
    return PQCW_HS_ERR_AUTH;
  }

  pqcw_sha256_update(&hs->transcript, tag_r, PQCW_TAG_LEN);
  pqcw_sha256_final(&hs->transcript, hs->th3);
  pqcw_hs_expand(hs, "conf I", ctx, hs->th3, hs->kc_i, sizeof(hs->kc_i));
  pqcw_hs_session_keys(hs, ctx);

  if(pqcw_hdr_read(in, len, &h) != 0) {
    return PQCW_HS_ERR_PARSE;
  }
  h.type = PQCW_T_CLS_FIN;
  pqcw_hdr_write(out, &h);
  signed_input(m, "SIG I", ctx, hs->th3);
  if(pqcw_ed25519_sign(out + PQCW_HDR_LEN, m, sizeof(m), hs->cfg.own_sk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  pqcw_hs_tag(out + PQCW_HDR_LEN + PQCW_ED25519_SIG_LEN, hs->kc_i, hs->th3);
  pqcw_wipe(hs->kc_i, sizeof(hs->kc_i));
  *outlen = m3len;
  return PQCW_HS_SEND_DONE;
}

int pqcw_cls_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len) {
  uint8_t ctx[PQCW_CTX_LEN], tag[PQCW_TAG_LEN], m[SIGNED_LEN];
  if(len != PQCW_HDR_LEN + PQCW_ED25519_SIG_LEN + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  signed_input(m, "SIG I", ctx, hs->th3);
  if(pqcw_ed25519_verify(in + PQCW_HDR_LEN, m, sizeof(m), hs->peer_pk) != 0) {
    return PQCW_HS_ERR_AUTH;
  }
  pqcw_hs_tag(tag, hs->kc_i, hs->th3);
  return pqcw_ct_memcmp(tag, in + PQCW_HDR_LEN + PQCW_ED25519_SIG_LEN, PQCW_TAG_LEN) == 0
         ? PQCW_HS_DONE : PQCW_HS_ERR_AUTH;
}
