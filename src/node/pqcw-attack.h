/*
 * On-path downgrade adversary for Experiment C, run on a compromised
 * forwarder. It inspects every IPv6 packet the node forwards (netstack IP
 * output hook) and, for KA_INIT (M1) handshake messages:
 *
 *   PQCW_ATK_FORGE_REJECT  injects a forged, unauthenticated KA_REJECT that
 *                          asks the initiator to fall back to ML-KEM-512;
 *   PQCW_ATK_TAMPER_SUITE  rewrites the ephemeral level of the first M1 to
 *                          ML-KEM-512 in transit (UDP checksum fixed up).
 *
 * Experiment G (PQ-Frag DoS), for every forwarded PQ-Frag DATA block of any
 * handshake message, with the source address spoofed so that the forgeries
 * look like they come from the legitimate peer:
 *
 *   PQCW_ATK_NACK_FLOOD    on the last block of each round, injects
 *                          PQCW_ATK_FLOOD_N forged NACKs requesting every
 *                          block, to the block's sender (round and, for
 *                          guarded transfers, the anchor echo copied from the
 *                          observed block: the strongest on-path forgery);
 *   PQCW_ATK_POISON        injects a corrupted copy of the next block
 *                          (index + 1, payload bit-flipped) to the receiver
 *                          ahead of the genuine one.
 */
#ifndef PQCW_ATTACK_H
#define PQCW_ATTACK_H

#include <stdint.h>

#define PQCW_ATK_NONE 0u
#define PQCW_ATK_FORGE_REJECT 1u
#define PQCW_ATK_TAMPER_SUITE 2u
#define PQCW_ATK_NACK_FLOOD 4u
#define PQCW_ATK_POISON 8u
#define PQCW_ATK_FLOOD_N 4u

typedef struct {
  uint32_t m1_seen;
  uint32_t rejects_forged;
  uint32_t m1_tampered;
  uint32_t data_seen;      /* forwarded PQ-Frag DATA blocks */
  uint32_t nack_forged;
  uint32_t data_forged;
  uint32_t forged_bytes;   /* UDP payload bytes injected */
  uint32_t forge_dropped;  /* forgeries lost to a full queue */
} pqcw_atk_stats_t;

extern pqcw_atk_stats_t pqcw_atk_stats;

/* mode: bitwise OR of PQCW_ATK_* (0 disables). */
void pqcw_atk_enable(uint8_t mode, uint16_t udp_port);

#endif /* PQCW_ATTACK_H */
