/*
 * Hybrid KEM-Auth: ephemeral X25519 (RFC 7748) + ML-KEM-512 (FIPS 203)
 * with signatureless static ML-KEM-512 mutual authentication
 * (docs/ARCHITECTURE.md, Section 1.7.2).
 *
 *   M1 HYB_INIT : hdr(6) | id_I(2) | offer(1) | n_I(16) | pk_e(800) | pk_xI(32) | ct_R(768) = 1625 B
 *   M2 HYB_RESP : hdr(6) | n_R(16) | ct_e(768) | pk_xR(32) | ct_I(768) | tag_R(16)          = 1606 B
 *   M3 HYB_FIN  : hdr(6) | tag_I(16)                                                        = 22 B
 *
 *   ss_e = SHA3-256(ss_pq || ss_x || pk_xR || pk_xI || "KAW1-HYB")  (non-standard X-Wing-style QSF)
 *   PRK  = HKDF-Extract(n_I || n_R, ss_s || ss_e || ss_i)
 *   kc_R = Expand(PRK, "conf R" || ctx || TH2), tag_R = HMAC(kc_R, TH2)[0..16)
 *   kc_I = Expand(PRK, "conf I" || ctx || TH3), tag_I = HMAC(kc_I, TH3)[0..16)
 *   keys = Expand(PRK, "sess"   || ctx || TH3, 32)
 */
#include <string.h>

#include "drbg.h"
#include "hs_internal.h"

static const char CTX_LABEL[4] = { 'H', 'Y', 'B', '1' };

static void derive_prk(pqcw_hs_t *hs) {
  uint8_t salt[2 * PQCW_NONCE_LEN];
  pqcw_iov_t ikm[3] = {
    { hs->ss_s, PQCW_KEM_SS_LEN },
    { hs->ss_e, PQCW_KEM_SS_LEN },
    { hs->ss_i, PQCW_KEM_SS_LEN },
  };
  memcpy(salt, hs->n_i, PQCW_NONCE_LEN);
  memcpy(salt + PQCW_NONCE_LEN, hs->n_r, PQCW_NONCE_LEN);
  pqcw_hkdf_extract(hs->prk, salt, sizeof(salt), ikm, 3);
}

int pqcw_hyb_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen) {
  pqcw_level_t ls = (pqcw_level_t)hs->cfg.policy->static_level;
  size_t ctlen = pqcw_kem_ct_len(ls);
  size_t n;

  if(hs->level != PQCW_L512 || ls != PQCW_L512) {
    return PQCW_HS_ERR_POLICY;
  }
  n = pqcw_hs_m1_common(hs, PQCW_T_HYB_INIT, out, cap);
  if(n == 0 || cap < n + PQCW_X25519_PK_LEN + ctlen) {
    return PQCW_HS_ERR_BUF;
  }
  if(pqcw_x25519_keypair(hs->pk_x_i, hs->sk_x) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  memcpy(out + n, hs->pk_x_i, PQCW_X25519_PK_LEN);
  n += PQCW_X25519_PK_LEN;
  if(pqcw_kem_enc(ls, out + n, hs->ss_s, hs->peer_pk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  *outlen = n + ctlen;
  return PQCW_HS_SEND;
}

int pqcw_hyb_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen) {
  const pqcw_policy_t *pol = hs->cfg.policy;
  pqcw_level_t ls = (pqcw_level_t)pol->static_level;
  pqcw_hdr_t h;
  size_t pklen, ctle, ctls, m2len, off;
  const uint8_t *pk_e, *pk_x_i, *ct_r;
  uint8_t sk_x_r[PQCW_X25519_SK_LEN];
  uint8_t ss_pq[PQCW_KEM_SS_LEN], ss_x[PQCW_X25519_SS_LEN];
  uint8_t ctx[PQCW_CTX_LEN], th2[PQCW_HASH_LEN], kc_r[PQCW_HASH_LEN];
  int r;

  r = pqcw_hs_m1_check(hs, PQCW_T_HYB_INIT, in, len, out, cap, outlen);
  if(r != PQCW_HS_SEND) {
    return r;
  }
  if(pqcw_hdr_read(in, len, &h) != 0) {
    return PQCW_HS_ERR_PARSE;
  }
  if(h.level != PQCW_L512 || h.static_level != PQCW_L512 || ls != PQCW_L512) {
    return PQCW_HS_ERR_POLICY;
  }
  pklen = pqcw_kem_pk_len(PQCW_L512);
  ctle = pqcw_kem_ct_len(PQCW_L512);
  ctls = pqcw_kem_ct_len(PQCW_L512);
  if(len != PQCW_M1_PREFIX + pklen + PQCW_X25519_PK_LEN + ctls) {
    return PQCW_HS_ERR_PARSE;
  }
  m2len = PQCW_HDR_LEN + PQCW_NONCE_LEN + ctle + PQCW_X25519_PK_LEN + ctls + PQCW_TAG_LEN;
  if(cap < m2len) {
    return PQCW_HS_ERR_BUF;
  }
  pqcw_hs_hash_identities(hs);
  pk_e = in + PQCW_M1_PREFIX;
  pk_x_i = pk_e + pklen;
  ct_r = pk_x_i + PQCW_X25519_PK_LEN;

  if(pqcw_kem_dec(ls, hs->ss_s, ct_r, hs->cfg.own_sk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }

  h.type = PQCW_T_HYB_RESP;
  pqcw_hdr_write(out, &h);
  PQCLEAN_randombytes(hs->n_r, PQCW_NONCE_LEN);
  memcpy(out + PQCW_HDR_LEN, hs->n_r, PQCW_NONCE_LEN);
  off = PQCW_HDR_LEN + PQCW_NONCE_LEN;

  if(pqcw_kem_enc(PQCW_L512, out + off, ss_pq, pk_e) != 0) {
    pqcw_wipe(ss_pq, sizeof(ss_pq));
    return PQCW_HS_ERR_CRYPTO;
  }
  off += ctle;

  if(pqcw_x25519_keypair(out + off, sk_x_r) != 0) {
    pqcw_wipe(ss_pq, sizeof(ss_pq));
    pqcw_wipe(sk_x_r, sizeof(sk_x_r));
    return PQCW_HS_ERR_CRYPTO;
  }
  r = pqcw_x25519_dh(ss_x, sk_x_r, pk_x_i);
  pqcw_wipe(sk_x_r, sizeof(sk_x_r));
  if(r != 0) {
    pqcw_wipe(ss_pq, sizeof(ss_pq));
    pqcw_wipe(ss_x, sizeof(ss_x));
    return PQCW_HS_ERR_AUTH;
  }
  pqcw_hybrid_combine(hs->ss_e, ss_pq, ss_x, out + off, pk_x_i);
  pqcw_wipe(ss_pq, sizeof(ss_pq));
  pqcw_wipe(ss_x, sizeof(ss_x));
  off += PQCW_X25519_PK_LEN;

  if(pqcw_kem_enc(ls, out + off, hs->ss_i, hs->peer_pk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  off += ctls;

  pqcw_sha256_init(&hs->transcript);
  pqcw_sha256_update(&hs->transcript, in, len);
  pqcw_sha256_update(&hs->transcript, out, off);
  pqcw_sha256_peek(&hs->transcript, th2);

  derive_prk(hs);
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  pqcw_hs_expand(hs, "conf R", ctx, th2, kc_r, sizeof(kc_r));
  pqcw_hs_tag(out + off, kc_r, th2);

  pqcw_sha256_update(&hs->transcript, out + off, PQCW_TAG_LEN);
  pqcw_sha256_final(&hs->transcript, hs->th3);
  pqcw_hs_expand(hs, "conf I", ctx, hs->th3, hs->kc_i, sizeof(hs->kc_i));
  pqcw_hs_session_keys(hs, ctx);

  pqcw_wipe(kc_r, sizeof(kc_r));
  *outlen = m2len;
  return PQCW_HS_SEND;
}

int pqcw_hyb_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                   size_t *outlen) {
  size_t ctle = pqcw_kem_ct_len(PQCW_L512), ctls = pqcw_kem_ct_len(PQCW_L512);
  size_t body = PQCW_HDR_LEN + PQCW_NONCE_LEN + ctle + PQCW_X25519_PK_LEN + ctls;
  const uint8_t *ct_e, *pk_x_r, *ct_i, *tag_r;
  uint8_t ss_pq[PQCW_KEM_SS_LEN], ss_x[PQCW_X25519_SS_LEN];
  uint8_t ctx[PQCW_CTX_LEN], th2[PQCW_HASH_LEN], kc_r[PQCW_HASH_LEN], tag[PQCW_TAG_LEN];
  pqcw_hdr_t h;
  int ok;

  if(len != body + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  if(cap < PQCW_HDR_LEN + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_BUF;
  }
  memcpy(hs->n_r, in + PQCW_HDR_LEN, PQCW_NONCE_LEN);
  ct_e = in + PQCW_HDR_LEN + PQCW_NONCE_LEN;
  pk_x_r = ct_e + ctle;
  ct_i = pk_x_r + PQCW_X25519_PK_LEN;
  tag_r = in + body;

  if(pqcw_kem_dec(PQCW_L512, ss_pq, ct_e, hs->sk_e) != 0) {
    pqcw_wipe(ss_pq, sizeof(ss_pq));
    return PQCW_HS_ERR_CRYPTO;
  }
  if(pqcw_x25519_dh(ss_x, hs->sk_x, pk_x_r) != 0) {
    pqcw_wipe(ss_pq, sizeof(ss_pq));
    pqcw_wipe(ss_x, sizeof(ss_x));
    return PQCW_HS_ERR_AUTH;
  }
  pqcw_hybrid_combine(hs->ss_e, ss_pq, ss_x, pk_x_r, hs->pk_x_i);
  pqcw_wipe(ss_pq, sizeof(ss_pq));
  pqcw_wipe(ss_x, sizeof(ss_x));

  if(pqcw_kem_dec(PQCW_L512, hs->ss_i, ct_i, hs->cfg.own_sk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }

  pqcw_sha256_update(&hs->transcript, in, body);
  pqcw_sha256_peek(&hs->transcript, th2);
  derive_prk(hs);
  pqcw_hs_build_ctx(hs, CTX_LABEL, ctx);
  pqcw_hs_expand(hs, "conf R", ctx, th2, kc_r, sizeof(kc_r));
  pqcw_hs_tag(tag, kc_r, th2);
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
  h.type = PQCW_T_HYB_FIN;
  pqcw_hdr_write(out, &h);
  pqcw_hs_tag(out + PQCW_HDR_LEN, hs->kc_i, hs->th3);
  pqcw_wipe(hs->kc_i, sizeof(hs->kc_i));
  *outlen = PQCW_HDR_LEN + PQCW_TAG_LEN;
  return PQCW_HS_SEND_DONE;
}

int pqcw_hyb_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len) {
  uint8_t tag[PQCW_TAG_LEN];
  if(len != PQCW_HDR_LEN + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  pqcw_hs_tag(tag, hs->kc_i, hs->th3);
  return pqcw_ct_memcmp(tag, in + PQCW_HDR_LEN, PQCW_TAG_LEN) == 0 ? PQCW_HS_DONE
                                                                   : PQCW_HS_ERR_AUTH;
}
