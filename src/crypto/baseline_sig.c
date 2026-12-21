/*
 * Baseline: ephemeral ML-KEM + ML-DSA-44 signatures (SIGMA-I style),
 * system (a) in docs/ARCHITECTURE.md, Section 4.1. Same header, nonces,
 * policy binding and key schedule as KEM-Auth, so that the comparison
 * isolates the cost of signature-based authentication.
 *
 *   M1 SIG_INIT : hdr | id_I | offer | n_I | pk_e
 *   M2 SIG_RESP : hdr | n_R | ct_e | sig_R | tag_R
 *   M3 SIG_FIN  : hdr | sig_I | tag_I
 *
 *   TH2s  = H(M1 || hdr | n_R | ct_e)       sig_R = Sign_R("SIG R" || ctx || TH2s)
 *   TH2   = H(M1 || hdr | n_R | ct_e | sig_R), tag_R = HMAC(kc_R, TH2)
 *   TH3   = H(M1 || M2)                     sig_I = Sign_I("SIG I" || ctx || TH3)
 *   PRK   = HKDF-Extract(n_I || n_R, ss_e)  tag_I = HMAC(kc_I, TH3)
 */
#include <string.h>

#include "drbg.h"
#include "hs_internal.h"

static const char CTX_LABEL[4] = { 'S', 'I', 'G', '1' };
#define SIGNED_LEN (5u + PQCW_CTX_LEN + PQCW_HASH_LEN)

static void derive_prk(pqcw_hs_t *hs) {
  uint8_t salt[2 * PQCW_NONCE_LEN];
  pqcw_iov_t ikm = { hs->ss_e, PQCW_KEM_SS_LEN };
  memcpy(salt, hs->n_i, PQCW_NONCE_LEN);
  memcpy(salt + PQCW_NONCE_LEN, hs->n_r, PQCW_NONCE_LEN);
  pqcw_hkdf_extract(hs->prk, salt, sizeof(salt), &ikm, 1);
}

/* m = label(5) || ctx || th */
static void signed_input(uint8_t m[SIGNED_LEN], const char label[5],
                         const uint8_t ctx[PQCW_CTX_LEN], const uint8_t th[PQCW_HASH_LEN]) {
  memcpy(m, label, 5);
  memcpy(m + 5, ctx, PQCW_CTX_LEN);
  memcpy(m + 5 + PQCW_CTX_LEN, th, PQCW_HASH_LEN);
}

int pqcw_sig_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen) {
  size_t n = pqcw_hs_m1_common(hs, PQCW_T_SIG_INIT, out, cap);
  if(n == 0) {
    return PQCW_HS_ERR_BUF;
  }
  *outlen = n;
  return PQCW_HS_SEND;
}

int pqcw_sig_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen) {
  pqcw_level_t le;
  pqcw_hdr_t h;
  size_t ctle, off, m2len;
  uint8_t ctx[PQCW_CTX_LEN], th[PQCW_HASH_LEN], kc_r[PQCW_HASH_LEN], m[SIGNED_LEN];
  int r;

  r = pqcw_hs_m1_check(hs, PQCW_T_SIG_INIT, in, len, out, cap, outlen);
  if(r != PQCW_HS_SEND) {
    return r;
  }
  if(pqcw_hdr_read(in, len, &h) != 0) {
    return PQCW_HS_ERR_PARSE;
  }
  le = (pqcw_level_t)hs->level;
  ctle = pqcw_kem_ct_len(le);
  if(len != PQCW_M1_PREFIX + pqcw_kem_pk_len(le)) {
    return PQCW_HS_ERR_PARSE;
  }
  m2len = PQCW_HDR_LEN + PQCW_NONCE_LEN + ctle + PQCW_SIG_LEN + PQCW_TAG_LEN;
  if(cap < m2len) {
    return PQCW_HS_ERR_BUF;
  }
  pqcw_hs_hash_identities(hs);

  h.type = PQCW_T_SIG_RESP;
  pqcw_hdr_write(out, &h);
  PQCLEAN_randombytes(hs->n_r, PQCW_NONCE_LEN);
  memcpy(out + PQCW_HDR_LEN, hs->n_r, PQCW_NONCE_LEN);
  off = PQCW_HDR_LEN + PQCW_NONCE_LEN;
  if(pqcw_kem_enc(le, out + off, hs->ss_e, in + PQCW_M1_PREFIX) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  off += ctle;

  pqcw_sha256_init(&hs->transcript);
  pqcw_sha256_update(&hs->transcript, in, len);
  pqcw_sha256_update(&hs->transcript, out, off);
  pqcw_sha256_peek(&hs->transcript, th); /* TH2s */

  derive_prk(hs);
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  signed_input(m, "SIG R", ctx, th);
  if(pqcw_sig_sign(out + off, m, sizeof(m), hs->cfg.own_sk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  pqcw_sha256_update(&hs->transcript, out + off, PQCW_SIG_LEN);
  off += PQCW_SIG_LEN;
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

int pqcw_sig_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen) {
  pqcw_level_t le = (pqcw_level_t)hs->level;
  size_t ctle = pqcw_kem_ct_len(le);
  size_t pre = PQCW_HDR_LEN + PQCW_NONCE_LEN + ctle;
  size_t m3len = PQCW_HDR_LEN + PQCW_SIG_LEN + PQCW_TAG_LEN;
  const uint8_t *sig_r, *tag_r;
  uint8_t ctx[PQCW_CTX_LEN], th[PQCW_HASH_LEN], kc_r[PQCW_HASH_LEN], tag[PQCW_TAG_LEN];
  uint8_t m[SIGNED_LEN];
  pqcw_hdr_t h;
  int ok;

  if(len != pre + PQCW_SIG_LEN + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  if(cap < m3len) {
    return PQCW_HS_ERR_BUF;
  }
  memcpy(hs->n_r, in + PQCW_HDR_LEN, PQCW_NONCE_LEN);
  sig_r = in + pre;
  tag_r = sig_r + PQCW_SIG_LEN;
  if(pqcw_kem_dec(le, hs->ss_e, in + PQCW_HDR_LEN + PQCW_NONCE_LEN, hs->sk_e) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }

  pqcw_sha256_update(&hs->transcript, in, pre);
  pqcw_sha256_peek(&hs->transcript, th); /* TH2s */
  derive_prk(hs);
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  signed_input(m, "SIG R", ctx, th);
  if(pqcw_sig_verify(sig_r, m, sizeof(m), hs->peer_pk) != 0) {
    return PQCW_HS_ERR_AUTH;
  }
  pqcw_sha256_update(&hs->transcript, sig_r, PQCW_SIG_LEN);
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
  h.type = PQCW_T_SIG_FIN;
  pqcw_hdr_write(out, &h);
  signed_input(m, "SIG I", ctx, hs->th3);
  if(pqcw_sig_sign(out + PQCW_HDR_LEN, m, sizeof(m), hs->cfg.own_sk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  pqcw_hs_tag(out + PQCW_HDR_LEN + PQCW_SIG_LEN, hs->kc_i, hs->th3);
  pqcw_wipe(hs->kc_i, sizeof(hs->kc_i));
  *outlen = m3len;
  return PQCW_HS_SEND_DONE;
}

int pqcw_sig_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len) {
  uint8_t ctx[PQCW_CTX_LEN], tag[PQCW_TAG_LEN], m[SIGNED_LEN];
  if(len != PQCW_HDR_LEN + PQCW_SIG_LEN + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  signed_input(m, "SIG I", ctx, hs->th3);
  if(pqcw_sig_verify(in + PQCW_HDR_LEN, m, sizeof(m), hs->peer_pk) != 0) {
    return PQCW_HS_ERR_AUTH;
  }
  pqcw_hs_tag(tag, hs->kc_i, hs->th3);
  return pqcw_ct_memcmp(tag, in + PQCW_HDR_LEN + PQCW_SIG_LEN, PQCW_TAG_LEN) == 0
         ? PQCW_HS_DONE : PQCW_HS_ERR_AUTH;
}
