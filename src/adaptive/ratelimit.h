/*
 * Responder-side KA_INIT rate limiter (docs/ARCHITECTURE.md, Section 3.5):
 * at most `per_peer` INITs per peer and `total` INITs overall per fixed
 * window. Excess INITs are dropped before any decapsulation.
 * Deterministic, fixed-size table (oldest-window slot is recycled).
 */
#ifndef PQCW_RATELIMIT_H
#define PQCW_RATELIMIT_H

#include <stdint.h>

#define PQCW_RL_SLOTS 8u

typedef struct {
  uint16_t peer;
  uint32_t window;
  uint8_t count;
  uint8_t used;
} pqcw_rl_slot_t;

typedef struct {
  uint32_t window_s;
  uint8_t per_peer;
  uint8_t total;
  uint32_t cur_window;
  uint8_t cur_total;
  pqcw_rl_slot_t slot[PQCW_RL_SLOTS];
  uint32_t dropped;
} pqcw_rl_t;

void pqcw_rl_init(pqcw_rl_t *rl, uint32_t window_s, uint8_t per_peer, uint8_t total);
/* Returns 1 if an INIT from `peer` at time now_s may be processed. */
int pqcw_rl_allow(pqcw_rl_t *rl, uint16_t peer, uint32_t now_s);

#endif /* PQCW_RATELIMIT_H */
