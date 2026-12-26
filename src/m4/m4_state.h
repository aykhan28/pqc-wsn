/* Per-node protocol state of a Cortex-M4 sensor node (see m4_state.c). */
#ifndef PQCW_M4_STATE_H
#define PQCW_M4_STATE_H

#include <stddef.h>
#include <stdint.h>
#include "adaptive/admission.h"
#include "adaptive/controller.h"
#include "adaptive/policy.h"
#include "adaptive/ratelimit.h"
#include "crypto/handshake.h"
#include "crypto/pqc_prim.h"
#include "transport/pqfrag.h"

#define M4_SK_MAX (PQCW_SIG_SK_LEN > PQCW_KEM_SK_MAX ? PQCW_SIG_SK_LEN : PQCW_KEM_SK_MAX)
#define M4_PK_MAX (PQCW_KEM_PK_MAX > PQCW_SIG_PK_LEN ? PQCW_KEM_PK_MAX : PQCW_SIG_PK_LEN)

extern pqcw_policy_t m4_policy;
extern pqcw_ctrl_t m4_ctrl;
extern pqcw_rl_t m4_rl;
extern pqcw_adm_cfg_t m4_adm_cfg;
extern pqcw_adm_t m4_adm;
extern pqcw_hs_t m4_hs;
extern uint8_t m4_own_sk[M4_SK_MAX];
extern uint8_t m4_own_pk[M4_PK_MAX];
extern uint8_t m4_peer_pk[M4_PK_MAX];
extern uint8_t m4_hs_out[PQCW_HS_MSG_MAX];
extern size_t m4_hs_out_len;
extern uint8_t m4_msg_in[PQCW_HS_MSG_MAX];
extern pqf_tx_t m4_tx;
extern pqf_rx_t m4_rx;
extern uint8_t m4_dgram[PQF_MAX_DGRAM];
extern uint8_t m4_fbuf[64];

#endif /* PQCW_M4_STATE_H */
