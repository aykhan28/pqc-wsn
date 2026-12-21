/*
 * Deterministic SHAKE256-based random byte generator.
 *
 * Provides PQClean's randombytes() so that every simulation run is fully
 * reproducible from (simulation seed, node id). Each call ratchets the state
 * (backtracking resistance): out || K' = SHAKE256(K || ctr || "drbg").
 * NOT a replacement for a hardware TRNG on deployed nodes.
 */
#ifndef PQCW_DRBG_H
#define PQCW_DRBG_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint8_t key[32];
  uint64_t ctr;
} pqcw_drbg_t;

/* Seeds the global generator from arbitrary-length material. */
void pqcw_drbg_seed(const uint8_t *seed, size_t len);

/* Saves / restores the global generator (used for deterministic provisioning). */
void pqcw_drbg_save(pqcw_drbg_t *out);
void pqcw_drbg_restore(const pqcw_drbg_t *in);

/* Fills out with n bytes; matches PQClean's randombytes() contract. */
int PQCLEAN_randombytes(uint8_t *out, size_t n);

#endif /* PQCW_DRBG_H */
