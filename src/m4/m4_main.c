/*
 * Cortex-M4 footprint image of the pqc-wsn protocol stack.
 *
 * Links every code path a sensor node needs (KEM-Auth and the ML-DSA-44
 * baseline at all ML-KEM levels, PQ-Frag in both modes, the adaptive
 * controller, policy and rate limiter) so that the linker map and the call
 * graph (-fcallgraph-info=su) give exact flash, static RAM and worst-case
 * stack figures (scripts/m4_footprint.py). The image is built only to be
 * measured: main() runs a loopback handshake against a harness peer whose
 * state lives in this file and is excluded from the node totals.
 */
#include <string.h>
#include "crypto/drbg.h"
#include "crypto/pqc_cost.h"
#include "m4_state.h"

#define ID_I 2u
#define ID_R 1u

/* Harness: the emulated peer (responder), not part of a node's footprint. */
static pqcw_hs_t h_peer;
static uint8_t h_sk[M4_SK_MAX], h_pk[M4_PK_MAX], h_out[PQCW_HS_MSG_MAX];
volatile uint32_t m4_sink;

static const uint8_t *lookup(uint16_t id, void *arg) {
  (void)arg;
  return id == ID_R ? h_pk : m4_peer_pk;
}

static void cfg(pqcw_hs_cfg_t *c, pqcw_proto_t proto, pqcw_role_t role, uint16_t self,
                const uint8_t *sk, const uint8_t *pk) {
  memset(c, 0, sizeof(*c));
  c->proto = proto;
  c->role = role;
  c->self_id = self;
  c->peer_id = ID_R;
  c->policy = &m4_policy;
  c->own_sk = sk;
  c->own_pk = pk;
  c->lookup = lookup;
}

/* Carries one handshake message over PQ-Frag (loopback, no loss). */
static void transport(pqf_mode_t mode, uint8_t k, const uint8_t *msg, size_t len) {
  size_t n, fl = 0;
  uint16_t bp = pqf_block_payload(k, 104u, 40u);
  pqf_rx_init(&m4_rx, mode);
  pqf_tx_start(&m4_tx, mode, 0x1234u, 1u, msg, (uint16_t)len, bp, 8u);
  while((n = pqf_tx_next(&m4_tx, m4_dgram, sizeof(m4_dgram))) > 0) {
    pqf_rx_on_block(&m4_rx, m4_dgram, n, m4_fbuf, sizeof(m4_fbuf), &fl);
    if(fl > 0) {
      pqf_tx_on_feedback(&m4_tx, m4_fbuf, fl);
    }
  }
  pqf_rx_on_gap_timeout(&m4_rx, m4_fbuf, sizeof(m4_fbuf), &fl);
  m4_sink += pqf_tx_on_timeout(&m4_tx) + pqf_tx_timeout_ms(&m4_tx, 1000u, 25u);
}

static void handshake(pqcw_proto_t proto, pqcw_level_t le) {
  pqcw_hs_cfg_t ci, cr;
  size_t l1, l2, l3, d;
  uint16_t len;
  const uint8_t *m;
  if(proto == PQCW_PROTO_KEM_AUTH) {
    pqcw_provision_kem((pqcw_level_t)m4_policy.static_level, ID_I, m4_own_pk, m4_own_sk);
    pqcw_provision_kem((pqcw_level_t)m4_policy.static_level, ID_R, h_pk, h_sk);
  } else {
    pqcw_provision_sig(ID_I, m4_own_pk, m4_own_sk);
    pqcw_provision_sig(ID_R, h_pk, h_sk);
  }
  memcpy(m4_peer_pk, m4_own_pk, sizeof(m4_peer_pk));
  cfg(&ci, proto, PQCW_ROLE_INITIATOR, ID_I, m4_own_sk, m4_own_pk);
  cfg(&cr, proto, PQCW_ROLE_RESPONDER, ID_R, h_sk, h_pk);
  pqcw_hs_init(&m4_hs, &ci);
  pqcw_hs_init(&h_peer, &cr);
  pqcw_hs_start(&m4_hs, le, 0x1234u, m4_hs_out, sizeof(m4_hs_out), &m4_hs_out_len);
  transport(PQF_MODE_SELECTIVE, 2u, m4_hs_out, m4_hs_out_len);
  m = pqf_rx_msg(&m4_rx, &len);
  pqcw_hs_input(&h_peer, m, len, h_out, sizeof(h_out), &l2);
  pqf_rx_release(&m4_rx);
  transport(PQF_MODE_RAW, 0u, h_out, l2);
  m = pqf_rx_msg(&m4_rx, &len);
  memcpy(m4_msg_in, m, len);
  pqcw_hs_input(&m4_hs, m4_msg_in, len, m4_hs_out, sizeof(m4_hs_out), &l3);
  pqcw_hs_input(&h_peer, m4_hs_out, l3, NULL, 0, &d);
  l1 = pqcw_hs_build_reject(m4_hs_out, 0x1234u, 0u, PQCW_L768,
                            (pqcw_level_t)m4_policy.static_level, 1u, 1u);
  m4_sink += (uint32_t)(pqcw_hs_established(&m4_hs) + l1 + pqcw_cost_take_pending());
  pqcw_hs_clear(&m4_hs);
  pqcw_hs_clear(&h_peer);
}

int main(void) {
  pqcw_ctrl_in_t in;
  pqcw_ctrl_out_t out;
  static const uint8_t seed[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  pqcw_drbg_seed(seed, sizeof(seed));
  pqcw_policy_default(&m4_policy);
  pqcw_ctrl_init(&m4_ctrl, &m4_policy, NULL);
  pqcw_rl_init(&m4_rl, 60u, m4_policy.rate_max, 8u);
  memset(&in, 0, sizeof(in));
  in.e_rem_mj = 25920000u;
  in.t_life_rem_s = 31536000u;
  in.etx_x128 = 160u;
  in.rssi_dbm = -70;
  pqcw_ctrl_decide(&m4_ctrl, &in, &out);
  m4_sink += pqcw_ctrl_on_reject(&m4_ctrl, out.level, 1u) + pqcw_rl_allow(&m4_rl, ID_I, 1u);
  {
    /* Re-keying admission check (Phase 4.6). */
    pqcw_adm_in_t ai = {1u, 300u, 2u, 10u};
    pqcw_adm_cfg_default(&m4_adm_cfg, 0);
    pqcw_adm_init(&m4_adm);
    m4_sink += pqcw_adm_check(&m4_adm, &m4_adm_cfg, &ai, (uint32_t)m4_sink);
  }
  for(int l = PQCW_L512; l <= PQCW_L1024; l++) {
    handshake(PQCW_PROTO_KEM_AUTH, (pqcw_level_t)l);
  }
  handshake(PQCW_PROTO_SIG, PQCW_L512);
  return (int)m4_sink;
}
