/*
 * Security policy Pi (docs/ARCHITECTURE.md, Section 3.4).
 * 16-byte canonical serialization; D_Pi = SHA-256(serialization) is bound
 * into the handshake key-derivation context.
 */
#ifndef PQCW_POLICY_H
#define PQCW_POLICY_H

#include <stdint.h>

#include "../common/pqcw.h"

#define PQCW_POLICY_LEN 16u

typedef struct {
  uint16_t epoch;
  uint8_t floor;        /* pqcw_level_t: minimum ephemeral level */
  uint8_t target;       /* pqcw_level_t: preferred maximum ephemeral level */
  uint8_t static_level; /* pqcw_level_t: static KEM level Ls */
  uint8_t hyst;         /* consecutive windows before lowering */
  uint16_t dc_max_pm;   /* maximum radio duty cycle, permille */
  uint16_t beta_pm;     /* share of sustainable power for security, permille */
  uint16_t t_rk_min_s;  /* re-key interval bounds, seconds */
  uint16_t t_rk_max_s;
  uint8_t rate_max;     /* KA_INIT accepted per peer per window */
  uint8_t reserved;
} pqcw_policy_t;

/* Returns 0 iff the policy is internally consistent. */
int pqcw_policy_validate(const pqcw_policy_t *p);

void pqcw_policy_serialize(const pqcw_policy_t *p, uint8_t out[PQCW_POLICY_LEN]);
int pqcw_policy_parse(const uint8_t in[PQCW_POLICY_LEN], pqcw_policy_t *p);
void pqcw_policy_digest(const pqcw_policy_t *p, uint8_t out[PQCW_HASH_LEN]);

/* Bitmap of levels in [floor, target] (the initiator's offer). */
uint8_t pqcw_policy_offer(const pqcw_policy_t *p);

/* Default policy used by the experiments (epoch 1). */
void pqcw_policy_default(pqcw_policy_t *p);

#endif /* PQCW_POLICY_H */
