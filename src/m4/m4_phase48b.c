/*
 * Per-system Cortex-M4 footprint image for Phase 4.8b:
 *   PQCW_M4_SYS=2 : classical (X25519 + Ed25519, RAW 6LoWPAN)
 *   PQCW_M4_SYS=3 : hybrid (X25519 + ML-KEM-512 KEM-Auth, PQ-Frag)
 *   PQCW_M4_SYS=1 : (a) baseline_sig (ML-KEM-512 + ML-DSA-44, RAW 6LoWPAN)
 *   PQCW_M4_SYS=0 : (c) kem_auth_pqfrag (ML-KEM-512 KEM-Auth, PQ-Frag)
 *
 * The emulated harness peer lives here and is excluded from the node totals
 * in scripts/m4_footprint_phase48b.py (same convention as src/m4/m4_main.c).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "adaptive/policy.h"
#include "adaptive/ratelimit.h"
#include "crypto/drbg.h"
#include "crypto/handshake.h"
#include "crypto/pqc_cost.h"
#include "crypto/pqc_prim.h"
#include "transport/pqfrag.h"

#if PQCW_M4_SYS == 2
#define M4S_SK_LEN  PQCW_ED25519_SK_LEN
#define M4S_PK_LEN  PQCW_ED25519_PK_LEN
#define M4S_MSG_LEN 134u
#define M4S_PROTO   PQCW_PROTO_CLASSICAL
#define M4S_MODE    PQF_MODE_RAW
#define M4S_K       0u
#elif PQCW_M4_SYS == 3
#define M4S_SK_LEN  1632u
#define M4S_PK_LEN  800u
#define M4S_MSG_LEN 1625u
#define M4S_PROTO   PQCW_PROTO_HYBRID
#define M4S_MODE    PQF_MODE_SELECTIVE
#define M4S_K       2u
#elif PQCW_M4_SYS == 1
#define M4S_SK_LEN  PQCW_SIG_SK_LEN
#define M4S_PK_LEN  PQCW_SIG_PK_LEN
#define M4S_MSG_LEN 3226u
#define M4S_PROTO   PQCW_PROTO_SIG
#define M4S_MODE    PQF_MODE_RAW
#define M4S_K       0u
#else
#define M4S_SK_LEN  1632u
#define M4S_PK_LEN  800u
#define M4S_MSG_LEN 1593u
#define M4S_PROTO   PQCW_PROTO_KEM_AUTH
#define M4S_MODE    PQF_MODE_SELECTIVE
#define M4S_K       2u
#endif

extern pqcw_policy_t m4b_policy;
extern pqcw_rl_t m4b_rl;
extern pqcw_hs_t m4b_hs;
extern uint8_t m4b_own_sk[M4S_SK_LEN];
extern uint8_t m4b_own_pk[M4S_PK_LEN];
extern uint8_t m4b_peer_pk[M4S_PK_LEN];
extern uint8_t m4b_hs_out[M4S_MSG_LEN];
extern size_t m4b_hs_out_len;
extern uint8_t m4b_msg_in[M4S_MSG_LEN];
extern pqf_tx_t m4b_tx;
extern pqf_rx_t m4b_rx;
extern uint8_t m4b_dgram[PQF_MAX_DGRAM];
extern uint8_t m4b_fbuf[64];

#define ID_I 2u
#define ID_R 1u

/* Emulated peer (harness only, excluded from node totals). */
static pqcw_hs_t h_peer;
static uint8_t h_sk[M4S_SK_LEN], h_pk[M4S_PK_LEN], h_out[M4S_MSG_LEN];
volatile uint32_t m4_sink;

static const uint8_t *lookup(uint16_t id, void *arg) {
  (void)arg;
  return id == ID_R ? h_pk : m4b_peer_pk;
}

static void cfg(pqcw_hs_cfg_t *c, pqcw_role_t role, uint16_t self,
                const uint8_t *sk, const uint8_t *pk) {
  memset(c, 0, sizeof(*c));
  c->proto = M4S_PROTO;
  c->role = role;
  c->self_id = self;
  c->peer_id = ID_R;
  c->policy = &m4b_policy;
  c->own_sk = sk;
  c->own_pk = pk;
  c->lookup = lookup;
}

static void transport(const uint8_t *msg, size_t len) {
  size_t n, fl = 0;
  uint16_t bp = pqf_block_payload(M4S_K, 104u, 40u);
  pqf_rx_init(&m4b_rx, M4S_MODE);
  pqf_tx_start(&m4b_tx, M4S_MODE, 0x1234u, 1u, msg, (uint16_t)len, bp, 8u);
  while((n = pqf_tx_next(&m4b_tx, m4b_dgram, sizeof(m4b_dgram))) > 0) {
    pqf_rx_on_block(&m4b_rx, m4b_dgram, n, m4b_fbuf, sizeof(m4b_fbuf), &fl);
    if(fl > 0) {
      pqf_tx_on_feedback(&m4b_tx, m4b_fbuf, fl);
    }
  }
  pqf_rx_on_gap_timeout(&m4b_rx, m4b_fbuf, sizeof(m4b_fbuf), &fl);
  m4_sink += pqf_tx_on_timeout(&m4b_tx) + pqf_tx_timeout_ms(&m4b_tx, 1000u, 25u);
}

int main(void) {
  static const uint8_t seed[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  pqcw_hs_cfg_t ci, cr;
  size_t l2 = 0, l3 = 0, d = 0;
  uint16_t len = 0;
  const uint8_t *m;

  pqcw_drbg_seed(seed, sizeof(seed));
  pqcw_policy_default(&m4b_policy);
  pqcw_rl_init(&m4b_rl, 60u, m4b_policy.rate_max, 8u);
  m4_sink += pqcw_rl_allow(&m4b_rl, ID_I, 1u);

#if PQCW_M4_SYS == 2
  pqcw_provision_ed25519(ID_I, m4b_own_pk, m4b_own_sk);
  pqcw_provision_ed25519(ID_R, h_pk, h_sk);
#elif PQCW_M4_SYS == 1
  pqcw_provision_sig(ID_I, m4b_own_pk, m4b_own_sk);
  pqcw_provision_sig(ID_R, h_pk, h_sk);
#else
  pqcw_provision_kem(PQCW_L512, ID_I, m4b_own_pk, m4b_own_sk);
  pqcw_provision_kem(PQCW_L512, ID_R, h_pk, h_sk);
#endif
  memcpy(m4b_peer_pk, m4b_own_pk, sizeof(m4b_peer_pk));

  cfg(&ci, PQCW_ROLE_INITIATOR, ID_I, m4b_own_sk, m4b_own_pk);
  cfg(&cr, PQCW_ROLE_RESPONDER, ID_R, h_sk, h_pk);
  pqcw_hs_init(&m4b_hs, &ci);
  pqcw_hs_init(&h_peer, &cr);
  pqcw_hs_start(&m4b_hs, PQCW_L512, 0x1234u, m4b_hs_out, sizeof(m4b_hs_out), &m4b_hs_out_len);
  transport(m4b_hs_out, m4b_hs_out_len);
  m = pqf_rx_msg(&m4b_rx, &len);
  pqcw_hs_input(&h_peer, m, len, h_out, sizeof(h_out), &l2);
  pqf_rx_release(&m4b_rx);
  transport(h_out, l2);
  m = pqf_rx_msg(&m4b_rx, &len);
  memcpy(m4b_msg_in, m, len);
  pqcw_hs_input(&m4b_hs, m4b_msg_in, len, m4b_hs_out, sizeof(m4b_hs_out), &l3);
  pqcw_hs_input(&h_peer, m4b_hs_out, l3, NULL, 0, &d);
  m4_sink += (uint32_t)(pqcw_hs_established(&m4b_hs) + pqcw_cost_take_pending());
  pqcw_hs_clear(&m4b_hs);
  pqcw_hs_clear(&h_peer);
  return (int)m4_sink;
}
