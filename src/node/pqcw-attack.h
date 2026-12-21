/*
 * On-path downgrade adversary for Experiment C, run on a compromised
 * forwarder. It inspects every IPv6 packet the node forwards (netstack IP
 * output hook) and, for KA_INIT (M1) handshake messages:
 *
 *   PQCW_ATK_FORGE_REJECT  injects a forged, unauthenticated KA_REJECT that
 *                          asks the initiator to fall back to ML-KEM-512;
 *   PQCW_ATK_TAMPER_SUITE  rewrites the ephemeral level of the first M1 to
 *                          ML-KEM-512 in transit (UDP checksum fixed up).
 */
#ifndef PQCW_ATTACK_H
#define PQCW_ATTACK_H

#include <stdint.h>

#define PQCW_ATK_NONE 0u
#define PQCW_ATK_FORGE_REJECT 1u
#define PQCW_ATK_TAMPER_SUITE 2u

typedef struct {
  uint32_t m1_seen;
  uint32_t rejects_forged;
  uint32_t m1_tampered;
} pqcw_atk_stats_t;

extern pqcw_atk_stats_t pqcw_atk_stats;

/* mode: bitwise OR of PQCW_ATK_* (0 disables). */
void pqcw_atk_enable(uint8_t mode, uint16_t udp_port);

#endif /* PQCW_ATTACK_H */
