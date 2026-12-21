#include "drbg.h"

#include <string.h>

#include "fips202.h"

static pqcw_drbg_t g_drbg;

void pqcw_drbg_seed(const uint8_t *seed, size_t len) {
  shake256incctx st;
  static const uint8_t label[] = "pqcw-drbg-seed";
  shake256_inc_init(&st);
  shake256_inc_absorb(&st, label, sizeof(label) - 1);
  shake256_inc_absorb(&st, seed, len);
  shake256_inc_finalize(&st);
  shake256_inc_squeeze(g_drbg.key, sizeof(g_drbg.key), &st);
  shake256_inc_ctx_release(&st);
  g_drbg.ctr = 0;
}

void pqcw_drbg_save(pqcw_drbg_t *out) { *out = g_drbg; }

void pqcw_drbg_restore(const pqcw_drbg_t *in) { g_drbg = *in; }

int PQCLEAN_randombytes(uint8_t *out, size_t n) {
  shake256incctx st;
  uint8_t ctr[8];
  static const uint8_t label[] = "drbg";
  for(int i = 0; i < 8; i++) {
    ctr[i] = (uint8_t)(g_drbg.ctr >> (8 * i));
  }
  g_drbg.ctr++;
  shake256_inc_init(&st);
  shake256_inc_absorb(&st, g_drbg.key, sizeof(g_drbg.key));
  shake256_inc_absorb(&st, ctr, sizeof(ctr));
  shake256_inc_absorb(&st, label, sizeof(label) - 1);
  shake256_inc_finalize(&st);
  shake256_inc_squeeze(out, n, &st);
  /* Ratchet: the next key is squeezed after the output. */
  shake256_inc_squeeze(g_drbg.key, sizeof(g_drbg.key), &st);
  shake256_inc_ctx_release(&st);
  return 0;
}
