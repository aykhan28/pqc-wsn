/*
 * Per-node protocol state of a pqc-wsn sensor node on Cortex-M4, mirroring
 * the globals of src/node/pqc-node.c for one handshake session. Kept in its
 * own translation unit so that scripts/m4_footprint.py can attribute its
 * .bss to "session state" in the linker map.
 */
#include "m4_state.h"

pqcw_policy_t m4_policy;
pqcw_ctrl_t m4_ctrl;
pqcw_rl_t m4_rl;
pqcw_adm_cfg_t m4_adm_cfg;
pqcw_adm_t m4_adm;
pqcw_hs_t m4_hs;
uint8_t m4_own_sk[M4_SK_MAX];
uint8_t m4_own_pk[M4_PK_MAX];
uint8_t m4_peer_pk[M4_PK_MAX];
uint8_t m4_hs_out[PQCW_HS_MSG_MAX];
size_t m4_hs_out_len;
uint8_t m4_msg_in[PQCW_HS_MSG_MAX];
pqf_tx_t m4_tx;
pqf_rx_t m4_rx;
uint8_t m4_dgram[PQF_MAX_DGRAM];
uint8_t m4_fbuf[64];
