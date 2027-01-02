/*
 * pqc-wsn common definitions: security levels, handshake wire header,
 * status codes. See docs/ARCHITECTURE.md, Sections 1.3 and 3.4.
 */
#ifndef PQCW_H
#define PQCW_H

#include <stddef.h>
#include <stdint.h>

/* Security levels (ML-KEM parameter sets). Numeric order == strength order. */
typedef enum {
  PQCW_L512 = 0,
  PQCW_L768 = 1,
  PQCW_L1024 = 2,
  PQCW_LEVEL_COUNT = 3,
  PQCW_LEVEL_NONE = 0xFF
} pqcw_level_t;

#define PQCW_LEVEL_BIT(l) ((uint8_t)(1u << (l)))
#define PQCW_LEVEL_VALID(l) ((unsigned)(l) < PQCW_LEVEL_COUNT)

/* Handshake message types (low nibble of byte 0). */
enum {
  PQCW_T_KA_INIT = 1,
  PQCW_T_KA_RESP = 2,
  PQCW_T_KA_FIN = 3,
  PQCW_T_REJECT = 4,
  PQCW_T_SIG_INIT = 5,
  PQCW_T_SIG_RESP = 6,
  PQCW_T_SIG_FIN = 7,
  PQCW_T_CLS_INIT = 8,
  PQCW_T_CLS_RESP = 9,
  PQCW_T_CLS_FIN = 10,
  PQCW_T_HYB_INIT = 11,
  PQCW_T_HYB_RESP = 12,
  PQCW_T_HYB_FIN = 13
};

#define PQCW_VERSION 1u
#define PQCW_HDR_LEN 6u
#define PQCW_NONCE_LEN 16u
#define PQCW_TAG_LEN 16u
#define PQCW_ID_LEN 2u
#define PQCW_HASH_LEN 32u
#define PQCW_KEY_LEN 16u /* AES-128 session key per direction */

/* KA_REJECT reason codes. */
enum {
  PQCW_REJ_LEVEL_BELOW_FLOOR = 1,
  PQCW_REJ_POLICY_EPOCH = 2,
  PQCW_REJ_UNSUPPORTED = 3
};

/* Decoded common header. */
typedef struct {
  uint8_t type;
  uint8_t level;        /* ephemeral level Le */
  uint8_t static_level; /* static level Ls */
  uint16_t session_id;
  uint16_t epoch;
} pqcw_hdr_t;

/* Handshake step results shared by all handshake implementations. */
typedef enum {
  PQCW_HS_SEND = 1,        /* output message produced, keep going */
  PQCW_HS_SEND_DONE = 2,   /* output produced and session established */
  PQCW_HS_DONE = 3,        /* session established, nothing to send */
  PQCW_HS_RETRY = 4,       /* reject honoured: new INIT produced */
  PQCW_HS_IGNORED = 5,     /* message dropped (e.g. reject that would lower) */
  PQCW_HS_REJECT = 6,      /* responder produced a KA_REJECT */
  PQCW_HS_ERR_PARSE = -1,
  PQCW_HS_ERR_AUTH = -2,   /* MAC or signature verification failed */
  PQCW_HS_ERR_POLICY = -3, /* level/epoch policy violation */
  PQCW_HS_ERR_STATE = -4,
  PQCW_HS_ERR_CRYPTO = -5,
  PQCW_HS_ERR_BUF = -6
} pqcw_hs_status_t;

static inline void pqcw_put16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static inline uint16_t pqcw_get16(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* Encodes the 6-byte header. */
static inline void pqcw_hdr_write(uint8_t *out, const pqcw_hdr_t *h) {
  out[0] = (uint8_t)((PQCW_VERSION << 4) | (h->type & 0x0F));
  out[1] = (uint8_t)(((h->level & 0x03) << 6) | ((h->static_level & 0x03) << 4));
  pqcw_put16(out + 2, h->session_id);
  pqcw_put16(out + 4, h->epoch);
}

/* Decodes and validates the 6-byte header. Returns 0 on success. */
static inline int pqcw_hdr_read(const uint8_t *in, size_t len, pqcw_hdr_t *h) {
  if(len < PQCW_HDR_LEN || (in[0] >> 4) != PQCW_VERSION || (in[1] & 0x0F) != 0) {
    return -1;
  }
  h->type = in[0] & 0x0F;
  h->level = (in[1] >> 6) & 0x03;
  h->static_level = (in[1] >> 4) & 0x03;
  h->session_id = pqcw_get16(in + 2);
  h->epoch = pqcw_get16(in + 4);
  if(!PQCW_LEVEL_VALID(h->level) || !PQCW_LEVEL_VALID(h->static_level)) {
    return -1;
  }
  return 0;
}

#endif /* PQCW_H */
