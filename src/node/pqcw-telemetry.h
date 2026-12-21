/*
 * Node telemetry: 6LoWPAN frame counters (netstack sniffer), unicast MAC
 * transmission attempts incl. retries (link-stats wrapper), application
 * counters and Energest (CPU, LPM, TX, LISTEN, calibrated CRYPTO).
 *
 * Output format (one line, key=value, parsed by scripts/run_experiments.py):
 *   PQCW_TM id=<n> tag=<snapshot tag> t_ms=<node ms> ... e_*_us=<Energest us>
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
void pqcw_tm_print(const char *tag, uint64_t crypto_cycles);
/* Energest time of a type in milliseconds / microseconds. */
uint32_t pqcw_tm_energest_ms(int type);
uint64_t pqcw_tm_energest_us(int type);

#endif /* PQCW_TELEMETRY_H */
