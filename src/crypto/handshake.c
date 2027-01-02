#include "handshake.h"

#include <string.h>

#include "drbg.h"
#include "hs_internal.h"

#ifndef PQCW_ENABLE_KEM_AUTH
#define PQCW_ENABLE_KEM_AUTH 1
#endif
#ifndef PQCW_ENABLE_SIG
#define PQCW_ENABLE_SIG 1
#endif
#ifndef PQCW_ENABLE_CLASSICAL
#define PQCW_ENABLE_CLASSICAL 1
#endif
#ifndef PQCW_ENABLE_HYBRID
#define PQCW_ENABLE_HYBRID 1
#endif

/* ------------------------------------------------------------------ */
/* Helpers                                                              */
/* ------------------------------------------------------------------ */

void pqcw_hs_build_ctx(const pqcw_hs_t *hs, const char label[4], uint8_t out[PQCW_CTX_LEN]) {
  uint16_t id_i, id_r;
  if(hs->cfg.role == PQCW_ROLE_INITIATOR) {
    id_i = hs->cfg.self_id;
    id_r = hs->peer_id;
  } else {
    id_i = hs->peer_id;
    id_r = hs->cfg.self_id;
  }
  memcpy(out, label, 4);
  out[4] = hs->suite;
  pqcw_put16(out + 5, hs->cfg.policy->epoch);
  pqcw_put16(out + 7, id_i);
  pqcw_put16(out + 9, id_r);
  memcpy(out + 11, hs->h_pk_i, PQCW_HASH_LEN);
  memcpy(out + 11 + PQCW_HASH_LEN, hs->h_pk_r, PQCW_HASH_LEN);
  memcpy(out + 11 + 2 * PQCW_HASH_LEN, hs->policy_digest, PQCW_HASH_LEN);
}

void pqcw_hs_expand(const pqcw_hs_t *hs, const char *label, const uint8_t ctx[PQCW_CTX_LEN],
                    const uint8_t th[PQCW_HASH_LEN], uint8_t *out, size_t outlen) {
  pqcw_iov_t info[3] = {
    { (const uint8_t *)label, strlen(label) },
    { ctx, PQCW_CTX_LEN },
    { th, PQCW_HASH_LEN },
  };
  pqcw_hkdf_expand(out, outlen, hs->prk, info, 3);
}

void pqcw_hs_tag(uint8_t tag[PQCW_TAG_LEN], const uint8_t key[PQCW_HASH_LEN],
                 const uint8_t th[PQCW_HASH_LEN]) {
  uint8_t full[PQCW_HASH_LEN];
  pqcw_iov_t m = { th, PQCW_HASH_LEN };
  pqcw_hmac_sha256(full, key, PQCW_HASH_LEN, &m, 1);
  memcpy(tag, full, PQCW_TAG_LEN);
  pqcw_wipe(full, sizeof(full));
}

void pqcw_hs_session_keys(pqcw_hs_t *hs, const uint8_t ctx[PQCW_CTX_LEN]) {
  uint8_t k[2 * PQCW_KEY_LEN];
  pqcw_hs_expand(hs, "sess", ctx, hs->th3, k, sizeof(k));
  memcpy(hs->k_ir, k, PQCW_KEY_LEN);
  memcpy(hs->k_ri, k + PQCW_KEY_LEN, PQCW_KEY_LEN);
  pqcw_wipe(k, sizeof(k));
}

static void wipe_ephemeral(pqcw_hs_t *hs) {
  pqcw_wipe(hs->sk_e, sizeof(hs->sk_e));
  pqcw_wipe(hs->sk_x, sizeof(hs->sk_x));
  pqcw_wipe(hs->pk_x_i, sizeof(hs->pk_x_i));
  pqcw_wipe(hs->ss_s, sizeof(hs->ss_s));
  pqcw_wipe(hs->ss_e, sizeof(hs->ss_e));
  pqcw_wipe(hs->ss_i, sizeof(hs->ss_i));
}

void pqcw_hs_fail(pqcw_hs_t *hs) {
  wipe_ephemeral(hs);
  pqcw_wipe(hs->prk, sizeof(hs->prk));
  pqcw_wipe(hs->kc_i, sizeof(hs->kc_i));
  pqcw_wipe(hs->k_ir, sizeof(hs->k_ir));
  pqcw_wipe(hs->k_ri, sizeof(hs->k_ri));
  pqcw_sha256_release(&hs->transcript);
  hs->state = PQCW_ST_FAILED;
}

size_t pqcw_hs_build_reject(uint8_t *out, uint16_t session_id, uint16_t epoch,
                            pqcw_level_t level, pqcw_level_t static_level,
                            uint8_t reason, uint8_t min_level) {
  pqcw_hdr_t h = { PQCW_T_REJECT, (uint8_t)level, (uint8_t)static_level, session_id, epoch };
  pqcw_hdr_write(out, &h);
  out[PQCW_HDR_LEN] = reason;
  out[PQCW_HDR_LEN + 1] = min_level;
  return PQCW_HDR_LEN + 2;
}

size_t pqcw_hs_msg_len(pqcw_proto_t proto, int msg_no, pqcw_level_t le, pqcw_level_t ls) {
  size_t pk = pqcw_kem_pk_len(le), ct = pqcw_kem_ct_len(le), cts = pqcw_kem_ct_len(ls);
  switch(proto) {
  case PQCW_PROTO_KEM_AUTH:
    switch(msg_no) {
    case 1: return PQCW_M1_PREFIX + pk + cts;
    case 2: return PQCW_HDR_LEN + PQCW_NONCE_LEN + ct + cts + PQCW_TAG_LEN;
    case 3: return PQCW_HDR_LEN + PQCW_TAG_LEN;
    default: return 0;
    }
  case PQCW_PROTO_SIG:
    switch(msg_no) {
    case 1: return PQCW_M1_PREFIX + pk;
    case 2: return PQCW_HDR_LEN + PQCW_NONCE_LEN + ct + PQCW_SIG_LEN + PQCW_TAG_LEN;
    case 3: return PQCW_HDR_LEN + PQCW_SIG_LEN + PQCW_TAG_LEN;
    default: return 0;
    }
  case PQCW_PROTO_CLASSICAL:
    switch(msg_no) {
    case 1: return PQCW_M1_PREFIX + PQCW_X25519_PK_LEN;
    case 2: return PQCW_HDR_LEN + PQCW_NONCE_LEN + PQCW_X25519_PK_LEN +
                   PQCW_ED25519_SIG_LEN + PQCW_TAG_LEN;
    case 3: return PQCW_HDR_LEN + PQCW_ED25519_SIG_LEN + PQCW_TAG_LEN;
    default: return 0;
    }
  case PQCW_PROTO_HYBRID:
    switch(msg_no) {
    case 1: return PQCW_M1_PREFIX + pk + PQCW_X25519_PK_LEN + cts;
    case 2: return PQCW_HDR_LEN + PQCW_NONCE_LEN + ct + PQCW_X25519_PK_LEN +
                   cts + PQCW_TAG_LEN;
    case 3: return PQCW_HDR_LEN + PQCW_TAG_LEN;
    default: return 0;
    }
  default:
    return 0;
  }
}

/* ------------------------------------------------------------------ */
/* Common M1 handling                                                   */
/* ------------------------------------------------------------------ */

size_t pqcw_hs_m1_common(pqcw_hs_t *hs, uint8_t type, uint8_t *out, size_t cap) {
  pqcw_level_t le = (pqcw_level_t)hs->level;
  size_t pklen = pqcw_kem_pk_len(le);
  pqcw_hdr_t h;

  if(cap < PQCW_M1_PREFIX + pklen) {
    return 0;
  }
  h.type = type;
  h.level = hs->level;
  h.static_level = hs->cfg.policy->static_level;
  h.session_id = hs->session_id;
  h.epoch = hs->cfg.policy->epoch;
  pqcw_hdr_write(out, &h);
  hs->suite = out[1];
  pqcw_put16(out + PQCW_HDR_LEN, hs->cfg.self_id);
  out[PQCW_HDR_LEN + PQCW_ID_LEN] = hs->offer;
  PQCLEAN_randombytes(hs->n_i, PQCW_NONCE_LEN);
  memcpy(out + PQCW_HDR_LEN + PQCW_ID_LEN + 1, hs->n_i, PQCW_NONCE_LEN);
  if(pqcw_kem_keypair(le, out + PQCW_M1_PREFIX, hs->sk_e) != 0) {
    return 0;
  }
  return PQCW_M1_PREFIX + pklen;
}

static uint8_t lowest_offered_at_or_above(uint8_t offer, uint8_t floor) {
  for(uint8_t l = floor; l < PQCW_LEVEL_COUNT; l++) {
    if(offer & PQCW_LEVEL_BIT(l)) {
      return l;
    }
  }
  return floor;
}

int pqcw_hs_m1_check(pqcw_hs_t *hs, uint8_t type, const uint8_t *in, size_t len,
                     uint8_t *out, size_t cap, size_t *outlen) {
  const pqcw_policy_t *pol = hs->cfg.policy;
  pqcw_hdr_t h;
  uint8_t offer;

  if(pqcw_hdr_read(in, len, &h) != 0 || h.type != type || len < PQCW_M1_PREFIX) {
    return PQCW_HS_ERR_PARSE;
  }
  offer = in[PQCW_HDR_LEN + PQCW_ID_LEN];
  if((offer & PQCW_LEVEL_BIT(h.level)) == 0 || (offer & ~0x07u) != 0) {
    return PQCW_HS_ERR_PARSE;
  }
  if(cap < PQCW_HDR_LEN + 2) {
    return PQCW_HS_ERR_BUF;
  }
  if(h.epoch != pol->epoch) {
    *outlen = pqcw_hs_build_reject(out, h.session_id, pol->epoch, (pqcw_level_t)h.level,
                                   (pqcw_level_t)h.static_level, PQCW_REJ_POLICY_EPOCH,
                                   pol->floor);
    return PQCW_HS_REJECT;
  }
  if(h.level < pol->floor) {
    *outlen = pqcw_hs_build_reject(out, h.session_id, pol->epoch, (pqcw_level_t)h.level,
                                   (pqcw_level_t)h.static_level, PQCW_REJ_LEVEL_BELOW_FLOOR,
                                   lowest_offered_at_or_above(offer, pol->floor));
    return PQCW_HS_REJECT;
  }
  hs->peer_id = pqcw_get16(in + PQCW_HDR_LEN);
  if(hs->peer_id == hs->cfg.self_id || hs->cfg.lookup == NULL) {
    return PQCW_HS_ERR_POLICY;
  }
  hs->peer_pk = hs->cfg.lookup(hs->peer_id, hs->cfg.lookup_arg);
  if(hs->peer_pk == NULL) {
    return PQCW_HS_ERR_POLICY;
  }
  hs->level = h.level;
  hs->first_level = h.level;
  hs->offer = offer;
  hs->suite = in[1];
  hs->session_id = h.session_id;
  memcpy(hs->n_i, in + PQCW_HDR_LEN + PQCW_ID_LEN + 1, PQCW_NONCE_LEN);
  return PQCW_HS_SEND;
}

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

int pqcw_hs_init(pqcw_hs_t *hs, const pqcw_hs_cfg_t *cfg) {
  memset(hs, 0, sizeof(*hs));
  if(cfg == NULL || cfg->policy == NULL || pqcw_policy_validate(cfg->policy) != 0 ||
     cfg->own_sk == NULL || cfg->own_pk == NULL) {
    return PQCW_HS_ERR_POLICY;
  }
  hs->cfg = *cfg;
  hs->state = PQCW_ST_IDLE;
  hs->level = PQCW_LEVEL_NONE;
  pqcw_policy_digest(cfg->policy, hs->policy_digest);
  return 0;
}

static size_t own_pk_len(const pqcw_hs_t *hs) {
  switch(hs->cfg.proto) {
  case PQCW_PROTO_KEM_AUTH:
  case PQCW_PROTO_HYBRID:
    return pqcw_kem_pk_len((pqcw_level_t)hs->cfg.policy->static_level);
  case PQCW_PROTO_SIG:
    return PQCW_SIG_PK_LEN;
  case PQCW_PROTO_CLASSICAL:
    return PQCW_ED25519_PK_LEN;
  default:
    return 0;
  }
}

/* H(pk_I) and H(pk_R) once the peer is known. */
static void hash_identities(pqcw_hs_t *hs) {
  size_t n = own_pk_len(hs);
  if(hs->cfg.role == PQCW_ROLE_INITIATOR) {
    pqcw_sha256(hs->h_pk_i, hs->cfg.own_pk, n);
    pqcw_sha256(hs->h_pk_r, hs->peer_pk, n);
  } else {
    pqcw_sha256(hs->h_pk_i, hs->peer_pk, n);
    pqcw_sha256(hs->h_pk_r, hs->cfg.own_pk, n);
  }
}

static int build_m1(pqcw_hs_t *hs, uint8_t *out, size_t cap, size_t *outlen) {
  int r;
  switch(hs->cfg.proto) {
#if PQCW_ENABLE_KEM_AUTH
  case PQCW_PROTO_KEM_AUTH:  r = pqcw_ka_build_m1(hs, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_SIG
  case PQCW_PROTO_SIG:       r = pqcw_sig_build_m1(hs, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_CLASSICAL
  case PQCW_PROTO_CLASSICAL: r = pqcw_cls_build_m1(hs, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_HYBRID
  case PQCW_PROTO_HYBRID:    r = pqcw_hyb_build_m1(hs, out, cap, outlen); break;
#endif
  default:                   r = PQCW_HS_ERR_POLICY; break;
  }
  if(r != PQCW_HS_SEND) {
    pqcw_hs_fail(hs);
    return r;
  }
  pqcw_sha256_init(&hs->transcript);
  pqcw_sha256_update(&hs->transcript, out, *outlen);
  hs->state = PQCW_ST_I_WAIT_M2;
  return PQCW_HS_SEND;
}

int pqcw_hs_start(pqcw_hs_t *hs, pqcw_level_t level, uint16_t session_id,
                  uint8_t *out, size_t cap, size_t *outlen) {
  const pqcw_policy_t *pol = hs->cfg.policy;
  if(hs->cfg.role != PQCW_ROLE_INITIATOR || hs->state != PQCW_ST_IDLE) {
    return PQCW_HS_ERR_STATE;
  }
  hs->offer = pqcw_policy_offer(pol);
  /* Downgrade guard: never propose below the floor or outside the offer. */
  if(!PQCW_LEVEL_VALID(level) || level < pol->floor || (hs->offer & PQCW_LEVEL_BIT(level)) == 0) {
    return PQCW_HS_ERR_POLICY;
  }
  if((hs->cfg.proto == PQCW_PROTO_CLASSICAL || hs->cfg.proto == PQCW_PROTO_HYBRID) &&
     level != PQCW_L512) {
    return PQCW_HS_ERR_POLICY;
  }
  hs->peer_id = hs->cfg.peer_id;
  hs->peer_pk = hs->cfg.lookup ? hs->cfg.lookup(hs->peer_id, hs->cfg.lookup_arg) : NULL;
  if(hs->peer_pk == NULL || hs->peer_id == hs->cfg.self_id) {
    return PQCW_HS_ERR_POLICY;
  }
  hash_identities(hs);
  hs->level = (uint8_t)level;
  hs->first_level = (uint8_t)level;
  hs->session_id = session_id;
  return build_m1(hs, out, cap, outlen);
}

/* Initiator: a REJECT is unauthenticated, so it may only RAISE the level. */
static int on_reject(pqcw_hs_t *hs, const pqcw_hdr_t *h, const uint8_t *in, size_t len,
                     uint8_t *out, size_t cap, size_t *outlen) {
  uint8_t min_level;
  if(len != PQCW_HDR_LEN + 2 || h->session_id != hs->session_id) {
    return PQCW_HS_IGNORED;
  }
  if(hs->cfg.proto == PQCW_PROTO_CLASSICAL || hs->cfg.proto == PQCW_PROTO_HYBRID) {
    return PQCW_HS_IGNORED;
  }
  min_level = in[PQCW_HDR_LEN + 1];
  if(!PQCW_LEVEL_VALID(min_level) || min_level <= hs->level ||
     (hs->offer & PQCW_LEVEL_BIT(min_level)) == 0) {
    return PQCW_HS_IGNORED;
  }
  /* Invariant: level only grows, hence never below first_level or floor. */
  wipe_ephemeral(hs);
  pqcw_sha256_release(&hs->transcript);
  hs->level = min_level;
  hs->reject_count++;
  return build_m1(hs, out, cap, outlen) == PQCW_HS_SEND ? PQCW_HS_RETRY : PQCW_HS_ERR_CRYPTO;
}

static uint8_t expected_resp_type(pqcw_proto_t proto) {
  switch(proto) {
  case PQCW_PROTO_KEM_AUTH:  return PQCW_T_KA_RESP;
  case PQCW_PROTO_SIG:       return PQCW_T_SIG_RESP;
  case PQCW_PROTO_CLASSICAL: return PQCW_T_CLS_RESP;
  case PQCW_PROTO_HYBRID:    return PQCW_T_HYB_RESP;
  default:                   return 0;
  }
}

static uint8_t expected_fin_type(pqcw_proto_t proto) {
  switch(proto) {
  case PQCW_PROTO_KEM_AUTH:  return PQCW_T_KA_FIN;
  case PQCW_PROTO_SIG:       return PQCW_T_SIG_FIN;
  case PQCW_PROTO_CLASSICAL: return PQCW_T_CLS_FIN;
  case PQCW_PROTO_HYBRID:    return PQCW_T_HYB_FIN;
  default:                   return 0;
  }
}

int pqcw_hs_input(pqcw_hs_t *hs, const uint8_t *in, size_t len,
                  uint8_t *out, size_t cap, size_t *outlen) {
  pqcw_hdr_t h;
  int r;

  *outlen = 0;
  if(pqcw_hdr_read(in, len, &h) != 0) {
    return PQCW_HS_ERR_PARSE;
  }
  if(hs->cfg.role == PQCW_ROLE_INITIATOR) {
    if(hs->state != PQCW_ST_I_WAIT_M2) {
      return PQCW_HS_IGNORED;
    }
    if(h.type == PQCW_T_REJECT) {
      return on_reject(hs, &h, in, len, out, cap, outlen);
    }
    if(h.type != expected_resp_type(hs->cfg.proto) || h.session_id != hs->session_id) {
      return PQCW_HS_IGNORED;
    }
    if(in[1] != hs->suite || h.epoch != hs->cfg.policy->epoch) {
      pqcw_hs_fail(hs);
      return PQCW_HS_ERR_AUTH;
    }
    switch(hs->cfg.proto) {
#if PQCW_ENABLE_KEM_AUTH
    case PQCW_PROTO_KEM_AUTH:  r = pqcw_ka_on_m2(hs, in, len, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_SIG
    case PQCW_PROTO_SIG:       r = pqcw_sig_on_m2(hs, in, len, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_CLASSICAL
    case PQCW_PROTO_CLASSICAL: r = pqcw_cls_on_m2(hs, in, len, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_HYBRID
    case PQCW_PROTO_HYBRID:    r = pqcw_hyb_on_m2(hs, in, len, out, cap, outlen); break;
#endif
    default:                   r = PQCW_HS_ERR_POLICY; break;
    }
    if(r == PQCW_HS_SEND_DONE) {
      hs->state = PQCW_ST_ESTABLISHED;
      wipe_ephemeral(hs);
    } else {
      pqcw_hs_fail(hs);
    }
    return r;
  }

  /* Responder */
  if(hs->state == PQCW_ST_IDLE) {
    switch(hs->cfg.proto) {
#if PQCW_ENABLE_KEM_AUTH
    case PQCW_PROTO_KEM_AUTH:  r = pqcw_ka_on_m1(hs, in, len, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_SIG
    case PQCW_PROTO_SIG:       r = pqcw_sig_on_m1(hs, in, len, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_CLASSICAL
    case PQCW_PROTO_CLASSICAL: r = pqcw_cls_on_m1(hs, in, len, out, cap, outlen); break;
#endif
#if PQCW_ENABLE_HYBRID
    case PQCW_PROTO_HYBRID:    r = pqcw_hyb_on_m1(hs, in, len, out, cap, outlen); break;
#endif
    default:                   r = PQCW_HS_ERR_POLICY; break;
    }
    if(r == PQCW_HS_SEND) {
      hs->state = PQCW_ST_R_WAIT_M3;
    } else if(r != PQCW_HS_REJECT) {
      pqcw_hs_fail(hs);
    }
    return r;
  }
  if(hs->state == PQCW_ST_R_WAIT_M3) {
    if(h.type != expected_fin_type(hs->cfg.proto) || h.session_id != hs->session_id) {
      return PQCW_HS_IGNORED;
    }
    if(in[1] != hs->suite || h.epoch != hs->cfg.policy->epoch) {
      pqcw_hs_fail(hs);
      return PQCW_HS_ERR_AUTH;
    }
    switch(hs->cfg.proto) {
#if PQCW_ENABLE_KEM_AUTH
    case PQCW_PROTO_KEM_AUTH:  r = pqcw_ka_on_m3(hs, in, len); break;
#endif
#if PQCW_ENABLE_SIG
    case PQCW_PROTO_SIG:       r = pqcw_sig_on_m3(hs, in, len); break;
#endif
#if PQCW_ENABLE_CLASSICAL
    case PQCW_PROTO_CLASSICAL: r = pqcw_cls_on_m3(hs, in, len); break;
#endif
#if PQCW_ENABLE_HYBRID
    case PQCW_PROTO_HYBRID:    r = pqcw_hyb_on_m3(hs, in, len); break;
#endif
    default:                   r = PQCW_HS_ERR_POLICY; break;
    }
    if(r == PQCW_HS_DONE) {
      hs->state = PQCW_ST_ESTABLISHED;
      wipe_ephemeral(hs);
      pqcw_wipe(hs->kc_i, sizeof(hs->kc_i));
    } else {
      pqcw_hs_fail(hs);
    }
    return r;
  }
  return PQCW_HS_IGNORED;
}

int pqcw_hs_established(const pqcw_hs_t *hs) { return hs->state == PQCW_ST_ESTABLISHED; }

void pqcw_hs_clear(pqcw_hs_t *hs) {
  pqcw_sha256_release(&hs->transcript);
  pqcw_wipe(hs, sizeof(*hs));
}

void pqcw_hs_hash_identities(pqcw_hs_t *hs) { hash_identities(hs); }
