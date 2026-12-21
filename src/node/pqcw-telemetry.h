/*
 * Node telemetry: 6LoWPAN frame counters (netstack sniffer), unicast MAC
 * transmission attempts incl. retries (link-stats wrapper), application
 * counters and Energest (CPU, LPM, TX, LISTEN, calibrated CRYPTO).
 *
 * Output format (one line, key=value, parsed by scripts/parse_telemetry.py):
 *   PQCW_TM id=<n> cfg=<cfg> mac=<mac> phase=<w0|w1|w2> t_ms=<sim ms> ...
 */
#ifndef PQCW_TELEMETRY_H
#define PQCW_TELEMETRY_H

#include <stdint.h>

typedef struct {
  uint32_t frames_tx;     /* 6LoWPAN frames handed to the MAC */
  uint32_t frames_rx;     /* 6LoWPAN frames received */
  uint32_t bytes_tx;      /* frame payload bytes (packetbuf) sent */
  uint32_t bytes_rx;
  uint32_t mac_tx_ucast;  /* unicast MAC transmission attempts incl. retries */
  uint32_t mac_tx_fail;   /* unicast packets not acknowledged */
  uint32_t app_tx_dgrams; /* PQ-Frag / handshake UDP datagrams sent */
  uint32_t app_tx_bytes;
  uint32_t app_rx_dgrams;
  uint32_t app_rx_bytes;
} pqcw_tm_counters_t;

extern pqcw_tm_counters_t pqcw_tm;

void pqcw_tm_init(void);
/* Prints one PQCW_TM line with cumulative counters. */
void pqcw_tm_print(const char *phase, uint64_t crypto_cycles);
/* Energest time of a type in milliseconds. */
uint32_t pqcw_tm_energest_ms(int type);

#endif /* PQCW_TELEMETRY_H */
