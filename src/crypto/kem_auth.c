/*
 * Signatureless KEM-Auth (docs/ARCHITECTURE.md, Section 1).
 *
 *   M1 KA_INIT : hdr | id_I | offer | n_I | pk_e | ct_R      (ct_R -> ss_s, to pk_R)
 *   M2 KA_RESP : hdr | n_R | ct_e | ct_I | tag_R             (ct_e -> ss_e, ct_I -> ss_i)
 *   M3 KA_FIN  : hdr | tag_I
 *
 *   PRK  = HKDF-Extract(n_I || n_R, ss_s || ss_e || ss_i)
 *   kc_R = Expand(PRK, "conf R" || ctx || TH2), tag_R = HMAC(kc_R, TH2)[0..16)
 *   kc_I = Expand(PRK, "conf I" || ctx || TH3), tag_I = HMAC(kc_I, TH3)[0..16)
 *   keys = Expand(PRK, "sess"   || ctx || TH3, 32)
 */
#include <string.h>

#include "drbg.h"
#include "hs_internal.h"

static const char CTX_LABEL[4] = { 'K', 'A', 'W', '1' };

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

int pqcw_ka_build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen) {
  pqcw_level_t ls = (pqcw_level_t)hs->cfg.policy->static_level;
  size_t n = pqcw_hs_m1_common(hs, PQCW_T_KA_INIT, out, cap);
  size_t ctlen = pqcw_kem_ct_len(ls);

  if(n == 0 || cap < n + ctlen) {
    return PQCW_HS_ERR_BUF;
  }
  /* Encapsulate to the responder's static key: implicit authentication of R. */
  if(pqcw_kem_enc(ls, out + n, hs->ss_s, hs->peer_pk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }
  *outlen = n + ctlen;
  return PQCW_HS_SEND;
}

int pqcw_ka_on_m1(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                  size_t *outlen) {
  const pqcw_policy_t *pol = hs->cfg.policy;
  pqcw_level_t ls = (pqcw_level_t)pol->static_level;
  pqcw_level_t le;
  pqcw_hdr_t h;
  size_t pklen, ctle, ctls, m2len, off;
  const uint8_t *pk_e, *ct_r;
  uint8_t ctx[PQCW_CTX_LEN], th2[PQCW_HASH_LEN], kc_r[PQCW_HASH_LEN];
  int r;

  r = pqcw_hs_m1_check(hs, PQCW_T_KA_INIT, in, len, out, cap, outlen);
  if(r != PQCW_HS_SEND) {
    return r;
  }
  if(pqcw_hdr_read(in, len, &h) != 0) {
    return PQCW_HS_ERR_PARSE;
  }
  if(h.static_level != ls) {
    return PQCW_HS_ERR_POLICY;
  }
  le = (pqcw_level_t)hs->level;
  pklen = pqcw_kem_pk_len(le);
  ctle = pqcw_kem_ct_len(le);
  ctls = pqcw_kem_ct_len(ls);
  if(len != PQCW_M1_PREFIX + pklen + ctls) {
    return PQCW_HS_ERR_PARSE;
  }
  m2len = PQCW_HDR_LEN + PQCW_NONCE_LEN + ctle + ctls + PQCW_TAG_LEN;
  if(cap < m2len) {
    return PQCW_HS_ERR_BUF;
  }
  pqcw_hs_hash_identities(hs);
  pk_e = in + PQCW_M1_PREFIX;
  ct_r = pk_e + pklen;

  if(pqcw_kem_dec(ls, hs->ss_s, ct_r, hs->cfg.own_sk) != 0) {
    return PQCW_HS_ERR_CRYPTO;
  }

  h.type = PQCW_T_KA_RESP;
  pqcw_hdr_write(out, &h);
  PQCLEAN_randombytes(hs->n_r, PQCW_NONCE_LEN);
  memcpy(out + PQCW_HDR_LEN, hs->n_r, PQCW_NONCE_LEN);
  off = PQCW_HDR_LEN + PQCW_NONCE_LEN;
  if(pqcw_kem_enc(le, out + off, hs->ss_e, pk_e) != 0 ||                       /* PFS */
     pqcw_kem_enc(ls, out + off + ctle, hs->ss_i, hs->peer_pk) != 0) {         /* auth I */
    return PQCW_HS_ERR_CRYPTO;
  }
  off += ctle + ctls;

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

int pqcw_ka_on_m2(pqcw_hs_t *hs, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                  size_t *outlen) {
  pqcw_level_t ls = (pqcw_level_t)hs->cfg.policy->static_level;
  pqcw_level_t le = (pqcw_level_t)hs->level;
  size_t ctle = pqcw_kem_ct_len(le), ctls = pqcw_kem_ct_len(ls);
  size_t body = PQCW_HDR_LEN + PQCW_NONCE_LEN + ctle + ctls;
  const uint8_t *ct_e, *ct_i, *tag_r;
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
  ct_i = ct_e + ctle;
  tag_r = in + body;

  if(pqcw_kem_dec(le, hs->ss_e, ct_e, hs->sk_e) != 0 ||
     pqcw_kem_dec(ls, hs->ss_i, ct_i, hs->cfg.own_sk) != 0) {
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
  h.type = PQCW_T_KA_FIN;
  pqcw_hdr_write(out, &h);
  pqcw_hs_tag(out + PQCW_HDR_LEN, hs->kc_i, hs->th3);
  pqcw_wipe(hs->kc_i, sizeof(hs->kc_i));
  *outlen = PQCW_HDR_LEN + PQCW_TAG_LEN;
  return PQCW_HS_SEND_DONE;
}

int pqcw_ka_on_m3(pqcw_hs_t *hs, const uint8_t *in, size_t len) {
  uint8_t tag[PQCW_TAG_LEN];
  if(len != PQCW_HDR_LEN + PQCW_TAG_LEN) {
    return PQCW_HS_ERR_PARSE;
  }
  pqcw_hs_tag(tag, hs->kc_i, hs->th3);
  return pqcw_ct_memcmp(tag, in + PQCW_HDR_LEN, PQCW_TAG_LEN) == 0 ? PQCW_HS_DONE
                                                                   : PQCW_HS_ERR_AUTH;
}
