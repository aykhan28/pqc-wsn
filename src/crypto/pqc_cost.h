/*
 * Hardware calibration table and cost accounting (docs/ARCHITECTURE.md, 2.5
 * and 1.7.4). All cycle counts are literature citations, NOT local hardware
 * measurements:
 *
 *   ML-KEM (m4fstack) / ML-DSA-44 (m4f):
 *     pqm4 (third_party/pqm4, commit 3d30868, benchmarks.md lines 14/17/20/98),
 *     NUCLEO-L4R5ZI Cortex-M4 at 24 MHz, zero wait states, arm-none-eabi-gcc
 *     11.3.1, mean values.
 *
 *   X25519 / Ed25519:
 *     Fujii & Aranha, "Curve25519 for the Cortex-M4 and beyond", LATINCRYPT
 *     2017 (LNCS 11368), Table 2 (p. 15, row "This work | Y | M4"), Teensy 3.2
 *     Cortex-M4 at 72 MHz, GCC 5.4.1 -O3 -mthumb, constant-time, 256-run mean.
 *
 * Every primitive call made by a handshake charges its cycles to a pending
 * counter. The execution environment (native test or Contiki-NG node) drains
 * the counter after each handshake step and converts it into simulated CPU
 * time and Energest CRYPTO energy.
 */
#ifndef PQCW_COST_H
#define PQCW_COST_H

#include <stdint.h>

#include "../common/pqcw.h"

typedef enum {
  PQCW_OP_KEM_KEYGEN = 0,
  PQCW_OP_KEM_ENCAPS = 1,
  PQCW_OP_KEM_DECAPS = 2,
  PQCW_OP_SIG_KEYGEN = 3,
  PQCW_OP_SIG_SIGN = 4,
  PQCW_OP_SIG_VERIFY = 5,
  PQCW_OP_X25519_KEYGEN = 6,
  PQCW_OP_X25519_DH = 7,
  PQCW_OP_ED25519_KEYGEN = 8,
  PQCW_OP_ED25519_SIGN = 9,
  PQCW_OP_ED25519_VERIFY = 10,
  PQCW_OP_COUNT = 11
} pqcw_op_t;

/* Cycles for one operation; level is ignored for ML-DSA-44 operations. */
uint32_t pqcw_cost_cycles(pqcw_op_t op, pqcw_level_t level);

/* Charges one operation to the pending and cumulative counters. */
void pqcw_cost_charge(pqcw_op_t op, pqcw_level_t level);

/* Returns and clears the cycles charged since the last call. */
uint64_t pqcw_cost_take_pending(void);

/* Cumulative cycles and per-operation call counts since the last reset. */
uint64_t pqcw_cost_total(void);
uint32_t pqcw_cost_count(pqcw_op_t op);
void pqcw_cost_reset(void);

/* Converts cycles to microseconds at f_cpu Hz, inflated by (1 + eps_permille/1000)
   to account for flash wait states at clock rates above 24 MHz. */
uint64_t pqcw_cost_cycles_to_us(uint64_t cycles, uint32_t f_cpu_hz, uint32_t eps_permille);

#endif /* PQCW_COST_H */
