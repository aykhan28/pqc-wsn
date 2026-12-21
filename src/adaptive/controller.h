/*
 * Downgrade-resistant adaptive PQC controller (docs/ARCHITECTURE.md, Section 3).
 *
 * Inputs (local measurements only): remaining energy, desired remaining
 * lifetime, radio duty cycle (Energest), ETX and RSSI to the RPL parent.
 * Outputs: ephemeral level Le, PQ-Frag block span k, re-key interval T_rk.
 *
 * Invariants enforced in code (and tested in tests/test_controller.c):
 *   I1  floor <= Le <= target of the current policy, always;
 *   I2  Le rises immediately; it falls by at most one step, and only after
 *       `hyst` consecutive decisions recommending a lower level;
 *   I3  an unauthenticated REJECT can only raise Le (within [floor, target]);
 *   I4  policy epochs are strictly monotonic.
 */
#ifndef PQCW_CONTROLLER_H
#define PQCW_CONTROLLER_H

#include <stdint.h>

#include "../common/pqcw.h"
#include "policy.h"

#define PQCW_ETX_DIVISOR 128u /* fixed point used by Contiki-NG link-stats */
#define PQCW_K_MAX 4u

typedef struct {
  uint32_t e_rem_mj;      /* remaining battery energy */
  uint32_t t_life_rem_s;  /* desired remaining lifetime */
  uint16_t dc_pm;         /* measured radio duty cycle, permille */
  uint16_t etx_x128;      /* ETX to parent, x128 */
  int16_t rssi_dbm;       /* RSSI of the parent link */
} pqcw_ctrl_in_t;

typedef struct {
  uint32_t f_cpu_hz;      /* calibrated MCU clock */
  uint32_t eps_pm;        /* wait-state inflation, permille */
  uint32_t p_cpu_uw;      /* active MCU power, microwatt */
  uint32_t e_frame_uj;    /* energy of one frame transmission incl. ACK reception */
  uint32_t t_frame_us;    /* air + turnaround time of one frame incl. ACK */
  uint16_t avail;         /* 6LoWPAN payload per 802.15.4 frame */
  uint16_t hc;            /* compressed IPv6+UDP header reserve */
  int16_t rssi_weak_dbm;  /* below this RSSI the link is treated one class worse */
} pqcw_ctrl_model_t;

typedef struct {
  uint8_t level;          /* pqcw_level_t */
  uint8_t k;              /* PQ-Frag block span (frames) */
  uint32_t t_rk_s;        /* re-key interval */
  uint32_t e_hs_uj;       /* predicted initiator energy of one handshake */
} pqcw_ctrl_out_t;

typedef struct {
  pqcw_policy_t policy;
  pqcw_ctrl_model_t model;
  uint8_t level;
  uint8_t lower_streak;
  uint8_t initialized;
  uint32_t decisions;
  uint32_t rejects_honoured;
  uint32_t rejects_ignored;
} pqcw_ctrl_t;

void pqcw_ctrl_model_default(pqcw_ctrl_model_t *m);
int pqcw_ctrl_init(pqcw_ctrl_t *c, const pqcw_policy_t *p, const pqcw_ctrl_model_t *m);

/* Accepts an (already authenticated) policy only if its epoch is newer;
   re-clamps the current level into the new [floor, target]. */
int pqcw_ctrl_policy_update(pqcw_ctrl_t *c, const pqcw_policy_t *p);

/* Block span from link quality: k = 4, 3, 2, 1 for ETX < 1.5, < 2, < 3, >= 3;
   one class lower if RSSI < rssi_weak_dbm. */
uint8_t pqcw_ctrl_k(const pqcw_ctrl_t *c, uint16_t etx_x128, int16_t rssi_dbm);

/* Predicted initiator energy (uJ) of one KEM-Auth handshake at level/k/ETX. */
uint32_t pqcw_ctrl_predict_uj(const pqcw_ctrl_t *c, pqcw_level_t level, uint8_t k,
                              uint16_t etx_x128);

void pqcw_ctrl_decide(pqcw_ctrl_t *c, const pqcw_ctrl_in_t *in, pqcw_ctrl_out_t *out);

/* Handles an unauthenticated REJECT asking for min_level while proposing cur.
   Returns the new level, or PQCW_LEVEL_NONE if the reject must be ignored. */
uint8_t pqcw_ctrl_on_reject(pqcw_ctrl_t *c, uint8_t cur, uint8_t min_level);

#endif /* PQCW_CONTROLLER_H */
