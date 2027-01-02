#include "pqc_cost.h"

/* [op][level], pqm4 means (see header). */
static const uint32_t kem_cycles[3][PQCW_LEVEL_COUNT] = {
  /* KeyGen */ { 392224u, 644195u, 1020202u },
  /* Encaps */ { 392864u, 664654u, 1037953u },
  /* Decaps */ { 430202u, 714194u, 1100982u },
};

static const uint32_t mldsa44_cycles[3] = {
  /* KeyGen */ 1426025u,
  /* Sign   */ 3943121u,
  /* Verify */ 1421623u,
};

/* Fujii & Aranha, LATINCRYPT 2017, Table 2 (p. 15, "This work | Y | M4"). */
static const uint32_t classical_cycles[5] = {
  /* X25519 KeyGen  */ 907240u,
  /* X25519 DH      */ 907240u,
  /* Ed25519 KeyGen */ 347225u,
  /* Ed25519 Sign   */ 496039u,
  /* Ed25519 Verify */ 1265078u,
};

static uint64_t g_pending;
static uint64_t g_total;
static uint32_t g_count[PQCW_OP_COUNT];

uint32_t pqcw_cost_cycles(pqcw_op_t op, pqcw_level_t level) {
  if(op <= PQCW_OP_KEM_DECAPS) {
    return PQCW_LEVEL_VALID(level) ? kem_cycles[op][level] : 0u;
  }
  if(op <= PQCW_OP_SIG_VERIFY) {
    return mldsa44_cycles[op - PQCW_OP_SIG_KEYGEN];
  }
  if(op < PQCW_OP_COUNT) {
    return classical_cycles[op - PQCW_OP_X25519_KEYGEN];
  }
  return 0u;
}

void pqcw_cost_charge(pqcw_op_t op, pqcw_level_t level) {
  uint32_t c = pqcw_cost_cycles(op, level);
  g_pending += c;
  g_total += c;
  if(op < PQCW_OP_COUNT) {
    g_count[op]++;
  }
}

uint64_t pqcw_cost_take_pending(void) {
  uint64_t p = g_pending;
  g_pending = 0;
  return p;
}

uint64_t pqcw_cost_total(void) { return g_total; }

uint32_t pqcw_cost_count(pqcw_op_t op) { return op < PQCW_OP_COUNT ? g_count[op] : 0u; }

void pqcw_cost_reset(void) {
  g_pending = 0;
  g_total = 0;
  for(int i = 0; i < PQCW_OP_COUNT; i++) {
    g_count[i] = 0;
  }
}

uint64_t pqcw_cost_cycles_to_us(uint64_t cycles, uint32_t f_cpu_hz, uint32_t eps_permille) {
  if(f_cpu_hz == 0) {
    return 0;
  }
  /* us = cycles * 1e6 / f * (1000 + eps) / 1000, rounded up. */
  uint64_t num = cycles * 1000000ull * (1000ull + eps_permille);
  uint64_t den = (uint64_t)f_cpu_hz * 1000ull;
  return (num + den - 1) / den;
}
