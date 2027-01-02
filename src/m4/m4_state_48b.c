/*
 * Per-system static state for Phase 4.8b Cortex-M4 footprint measurements
 * (classical, hybrid, (a) baseline_sig, (c) kem_auth_pqfrag).
 * Compiled once per system with -DPQCW_M4_SYS={0,1,2,3} into a separate ELF
 * by scripts/m4_footprint_phase48b.py.
 */
#include <stddef.h>
#include <stdint.h>

#include "adaptive/policy.h"
#include "adaptive/ratelimit.h"
#include "crypto/handshake.h"
#include "crypto/pqc_prim.h"
#include "transport/pqfrag.h"

#if PQCW_M4_SYS == 2 /* classical: X25519 + Ed25519 */
#define M4S_SK_LEN  PQCW_ED25519_SK_LEN
#define M4S_PK_LEN  PQCW_ED25519_PK_LEN
#define M4S_MSG_LEN 134u
#elif PQCW_M4_SYS == 3 /* hybrid: X25519 + ML-KEM-512 KEM-Auth */
#define M4S_SK_LEN  1632u
#define M4S_PK_LEN  800u
#define M4S_MSG_LEN 1625u
#elif PQCW_M4_SYS == 1 /* (a) baseline_sig: ML-KEM-512 + ML-DSA-44 */
#define M4S_SK_LEN  PQCW_SIG_SK_LEN
#define M4S_PK_LEN  PQCW_SIG_PK_LEN
#define M4S_MSG_LEN 3226u
#else /* (c) kem_auth_pqfrag: ML-KEM-512 KEM-Auth */
#define M4S_SK_LEN  1632u
#define M4S_PK_LEN  800u
#define M4S_MSG_LEN 1593u
#endif

pqcw_policy_t m4b_policy;
pqcw_rl_t m4b_rl;
pqcw_hs_t m4b_hs;
uint8_t m4b_own_sk[M4S_SK_LEN];
uint8_t m4b_own_pk[M4S_PK_LEN];
uint8_t m4b_peer_pk[M4S_PK_LEN];
uint8_t m4b_hs_out[M4S_MSG_LEN];
size_t m4b_hs_out_len;
uint8_t m4b_msg_in[M4S_MSG_LEN];
pqf_tx_t m4b_tx;
pqf_rx_t m4b_rx;
uint8_t m4b_dgram[PQF_MAX_DGRAM];
uint8_t m4b_fbuf[64];
