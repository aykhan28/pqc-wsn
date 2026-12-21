#include "pqcw-telemetry.h"

#include <stdio.h>

#include "contiki.h"
#include "net/link-stats.h"
#include "net/mac/mac.h"
#include "net/netstack.h"
#include "net/packetbuf.h"
#include "sys/energest.h"
#include "sys/node-id.h"

pqcw_tm_counters_t pqcw_tm;

static void sniff_in(void) {
  pqcw_tm.frames_rx++;
  pqcw_tm.bytes_rx += packetbuf_totlen();
}

static void sniff_out(int status) {
  (void)status;
  pqcw_tm.frames_tx++;
  pqcw_tm.bytes_tx += packetbuf_totlen();
}

NETSTACK_SNIFFER(pqcw_sniffer, sniff_in, sniff_out);

/* Linked with -Wl,--wrap,link_stats_packet_sent (see Makefile). */
void __real_link_stats_packet_sent(const linkaddr_t *lladdr, int status, int numtx);
void __wrap_link_stats_packet_sent(const linkaddr_t *lladdr, int status, int numtx);
void __wrap_link_stats_packet_sent(const linkaddr_t *lladdr, int status, int numtx) {
  if(numtx > 0) {
    pqcw_tm.mac_tx_ucast += (uint32_t)numtx;
  }
  if(status != MAC_TX_OK) {
    pqcw_tm.mac_tx_fail++;
  }
  __real_link_stats_packet_sent(lladdr, status, numtx);
}

void pqcw_tm_init(void) {
  netstack_sniffer_add(&pqcw_sniffer);
}

uint32_t pqcw_tm_energest_ms(int type) {
  return (uint32_t)(energest_type_time((energest_type_t)type) * 1000u / ENERGEST_SECOND);
}

void pqcw_tm_print(const char *phase, uint64_t crypto_cycles) {
  energest_flush();
  printf("PQCW_TM id=%u cfg=%s mac=%s phase=%s t_ms=%lu"
         " frames_tx=%lu frames_rx=%lu bytes_tx=%lu bytes_rx=%lu mac_tx_ucast=%lu mac_tx_fail=%lu"
         " app_tx_dgrams=%lu app_tx_bytes=%lu app_rx_dgrams=%lu app_rx_bytes=%lu"
         " e_cpu_ms=%lu e_lpm_ms=%lu e_tx_ms=%lu e_listen_ms=%lu e_crypto_ms=%lu crypto_cycles=%lu\n",
         node_id, PQCW_CFG_NAME, PQCW_MAC_NAME, phase,
         (unsigned long)(clock_time() * 1000u / CLOCK_SECOND),
         (unsigned long)pqcw_tm.frames_tx, (unsigned long)pqcw_tm.frames_rx,
         (unsigned long)pqcw_tm.bytes_tx, (unsigned long)pqcw_tm.bytes_rx,
         (unsigned long)pqcw_tm.mac_tx_ucast, (unsigned long)pqcw_tm.mac_tx_fail,
         (unsigned long)pqcw_tm.app_tx_dgrams, (unsigned long)pqcw_tm.app_tx_bytes,
         (unsigned long)pqcw_tm.app_rx_dgrams, (unsigned long)pqcw_tm.app_rx_bytes,
         (unsigned long)pqcw_tm_energest_ms(ENERGEST_TYPE_CPU),
         (unsigned long)pqcw_tm_energest_ms(ENERGEST_TYPE_LPM),
         (unsigned long)pqcw_tm_energest_ms(ENERGEST_TYPE_TRANSMIT),
         (unsigned long)pqcw_tm_energest_ms(ENERGEST_TYPE_LISTEN),
         (unsigned long)pqcw_tm_energest_ms(ENERGEST_TYPE_CRYPTO),
         (unsigned long)crypto_cycles);
}
