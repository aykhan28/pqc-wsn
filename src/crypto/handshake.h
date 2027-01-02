/*
 * Unified handshake API for the two authenticated key-establishment protocols
 * (docs/ARCHITECTURE.md, Section 1):
 *
 *   PQCW_PROTO_KEM_AUTH  signatureless KEM-Auth (static + ephemeral ML-KEM)
 *   PQCW_PROTO_SIG       baseline: ephemeral ML-KEM + ML-DSA-44 (SIGMA-I)
 *
 * Both are three-message protocols driven by the same calls:
 *
 *   initiator: pqcw_hs_start() -> M1 ; pqcw_hs_input(M2 | REJECT) -> M3 | M1'
 *   responder: pqcw_hs_input(M1) -> M2 | REJECT ; pqcw_hs_input(M3) -> done
 *
 * Downgrade protection (Section 3.3) is enforced here:
 *   - the initiator never proposes a level below the policy floor or outside
 *     its offer;
 *   - the responder rejects levels below its floor and epochs it does not hold;
 *   - an unauthenticated REJECT is honoured only if it RAISES the level within
 *     the offer;
 *   - offer, level, epoch and the policy digest are bound into every MAC.
 */
#ifndef PQCW_HANDSHAKE_H
#define PQCW_HANDSHAKE_H

#include <stddef.h>
#include <stdint.h>

#include "../adaptive/policy.h"
#include "../common/pqcw.h"
#include "hkdf.h"
#include "pqc_prim.h"

typedef enum {
  PQCW_PROTO_KEM_AUTH = 0,
  PQCW_PROTO_SIG = 1,
  PQCW_PROTO_CLASSICAL = 2,
  PQCW_PROTO_HYBRID = 3
} pqcw_proto_t;
typedef enum { PQCW_ROLE_INITIATOR = 0, PQCW_ROLE_RESPONDER = 1 } pqcw_role_t;

/* Largest handshake message of either protocol (SIG_RESP at ML-KEM-1024). */
#define PQCW_HS_MSG_MAX 4096u

/* Returns the long-term PUBLIC key of a peer (static KEM pk at the policy's
   static level for KEM-Auth, ML-DSA-44 pk for SIG), or NULL if unknown. */
typedef const uint8_t *(*pqcw_peer_lookup_fn)(uint16_t peer_id, void *arg);

typedef struct {
  pqcw_proto_t proto;
  pqcw_role_t role;
  uint16_t self_id;
  uint16_t peer_id;             /* initiator only: the responder */
  const pqcw_policy_t *policy;  /* must outlive the handshake */
  const uint8_t *own_sk;        /* static KEM sk (Ls) or ML-DSA-44 sk */
  const uint8_t *own_pk;        /* matching public key */
  pqcw_peer_lookup_fn lookup;   /* resolves peer public keys */
  void *lookup_arg;
} pqcw_hs_cfg_t;

typedef enum {
  PQCW_ST_IDLE = 0,
  PQCW_ST_I_WAIT_M2,
  PQCW_ST_R_WAIT_M3,
  PQCW_ST_ESTABLISHED,
  PQCW_ST_FAILED
} pqcw_hs_state_t;

typedef struct {
  pqcw_hs_cfg_t cfg;
  pqcw_hs_state_t state;
  uint8_t level;        /* current ephemeral level Le */
  uint8_t first_level;  /* level of the first proposal (raises only) */
  uint8_t offer;        /* initiator's offer bitmap */
  uint8_t suite;        /* encoded suite byte of the accepted proposal */
  uint8_t reject_count;
  uint16_t session_id;
  uint16_t peer_id;
  const uint8_t *peer_pk;
  uint8_t policy_digest[PQCW_HASH_LEN];
  uint8_t h_pk_i[PQCW_HASH_LEN];
  uint8_t h_pk_r[PQCW_HASH_LEN];
  uint8_t n_i[PQCW_NONCE_LEN];
  uint8_t n_r[PQCW_NONCE_LEN];
  uint8_t ss_s[PQCW_KEM_SS_LEN];
  uint8_t ss_e[PQCW_KEM_SS_LEN];
  uint8_t ss_i[PQCW_KEM_SS_LEN];
  uint8_t sk_e[PQCW_KEM_SK_MAX];
  uint8_t sk_x[PQCW_X25519_SK_LEN];
  uint8_t pk_x_i[PQCW_X25519_PK_LEN];
  uint8_t prk[PQCW_HASH_LEN];
  uint8_t th3[PQCW_HASH_LEN];
  uint8_t kc_i[PQCW_HASH_LEN];
  pqcw_sha256_t transcript;
  uint8_t k_ir[PQCW_KEY_LEN];  /* initiator -> responder */
  uint8_t k_ri[PQCW_KEY_LEN];  /* responder -> initiator */
} pqcw_hs_t;

int pqcw_hs_init(pqcw_hs_t *hs, const pqcw_hs_cfg_t *cfg);

/* Initiator: builds M1 at ephemeral level `level`. Returns PQCW_HS_SEND or
   PQCW_HS_ERR_POLICY if level is below the floor or outside the offer. */
int pqcw_hs_start(pqcw_hs_t *hs, pqcw_level_t level, uint16_t session_id,
                  uint8_t *out, size_t cap, size_t *outlen);

/* Processes one complete handshake message; may produce an output message. */
int pqcw_hs_input(pqcw_hs_t *hs, const uint8_t *in, size_t len,
                  uint8_t *out, size_t cap, size_t *outlen);

int pqcw_hs_established(const pqcw_hs_t *hs);

/* Wipes all secrets and releases the transcript hash. */
void pqcw_hs_clear(pqcw_hs_t *hs);

/* Expected message sizes (for frame-count prediction and tests). */
size_t pqcw_hs_msg_len(pqcw_proto_t proto, int msg_no, pqcw_level_t le, pqcw_level_t ls);

/* Builds a REJECT message (also used by tests to forge rejects). */
size_t pqcw_hs_build_reject(uint8_t *out, uint16_t session_id, uint16_t epoch,
                            pqcw_level_t level, pqcw_level_t static_level,
                            uint8_t reason, uint8_t min_level);

#endif /* PQCW_HANDSHAKE_H */
