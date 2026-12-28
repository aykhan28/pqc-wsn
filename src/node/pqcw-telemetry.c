#include "pqcw-telemetry.h"

#include <stdio.h>

#include "contiki.h"
#include "net/link-stats.h"
#include "net/mac/mac.h"
#include "net/netstack.h"
#include "net/packetbuf.h"
#include "sys/energest.h"
#include "sys/node-id.h"
#include "net/ipv6/uip.h"
#include "net/queuebuf.h"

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

#ifndef PQCW_EPH
#define PQCW_EPH 0
#endif
#ifndef PQCW_LSTLOG
#define PQCW_LSTLOG 0
#endif

/* Linked with -Wl,--wrap,link_stats_packet_sent (see Makefile). PQCW_LSTLOG=1
   (diagnostics) logs every link-stats update: destination, MAC status,
   transmissions, whether the frame was bound to the ephemeral slotframe
   (handle 3) and the ETX (x128) before / after the update. */
void __real_link_stats_packet_sent(const linkaddr_t *lladdr, int status, int numtx);
void __wrap_link_stats_packet_sent(const linkaddr_t *lladdr, int status, int numtx);
void __wrap_link_stats_packet_sent(const linkaddr_t *lladdr, int status, int numtx) {
#if PQCW_LSTLOG
  const struct link_stats *ls = link_stats_from_lladdr(lladdr);
  unsigned etx0 = ls != NULL ? ls->etx : 0;
#endif
  if(numtx > 0) {
    pqcw_tm.mac_tx_ucast += (uint32_t)numtx;
  }
  if(status != MAC_TX_OK) {
    pqcw_tm.mac_tx_fail++;
  }
#if PQCW_EPH
  {
    int pqcw_eph_ls_filter(int status, int *numtx);
    int n0 = numtx;
    if(pqcw_eph_ls_filter(status, &numtx)) {
      __real_link_stats_packet_sent(lladdr, status, numtx);
    }
    numtx = n0;
  }
#else
  __real_link_stats_packet_sent(lladdr, status, numtx);
#endif
#if PQCW_LSTLOG
  ls = link_stats_from_lladdr(lladdr);
  printf("PQCW_LST id=%u dst=%u st=%d ntx=%d sf=%u etx0=%u etx1=%u\n", node_id,
         lladdr != NULL ? lladdr->u8[LINKADDR_SIZE - 1] : 0, status, numtx,
         (unsigned)packetbuf_attr(PACKETBUF_ATTR_TSCH_SLOTFRAME), etx0,
         ls != NULL ? (unsigned)ls->etx : 0u);
#endif
}

void pqcw_tm_init(void) {
  netstack_sniffer_add(&pqcw_sniffer);
}

uint32_t pqcw_tm_energest_ms(int type) {
  return (uint32_t)(energest_type_time((energest_type_t)type) * 1000u / ENERGEST_SECOND);
}

uint64_t pqcw_tm_energest_us(int type) {
  return energest_type_time((energest_type_t)type) * 1000000u / ENERGEST_SECOND;
}

void pqcw_tm_print(const char *tag, uint64_t crypto_cycles) {
  energest_flush();
  printf("PQCW_TM id=%u tag=%s t_ms=%lu"
         " frames_tx=%lu frames_rx=%lu bytes_tx=%lu bytes_rx=%lu mac_tx_ucast=%lu mac_tx_fail=%lu"
         " app_tx_dgrams=%lu app_tx_bytes=%lu app_rx_dgrams=%lu app_rx_bytes=%lu"
         " e_tx_us=%llu e_listen_us=%llu e_crypto_us=%llu crypto_cycles=%llu\n",
         node_id, tag, (unsigned long)(clock_time() * 1000u / CLOCK_SECOND),
         (unsigned long)pqcw_tm.frames_tx, (unsigned long)pqcw_tm.frames_rx,
         (unsigned long)pqcw_tm.bytes_tx, (unsigned long)pqcw_tm.bytes_rx,
         (unsigned long)pqcw_tm.mac_tx_ucast, (unsigned long)pqcw_tm.mac_tx_fail,
         (unsigned long)pqcw_tm.app_tx_dgrams, (unsigned long)pqcw_tm.app_tx_bytes,
         (unsigned long)pqcw_tm.app_rx_dgrams, (unsigned long)pqcw_tm.app_rx_bytes,
         (unsigned long long)pqcw_tm_energest_us(ENERGEST_TYPE_TRANSMIT),
         (unsigned long long)pqcw_tm_energest_us(ENERGEST_TYPE_LISTEN),
         (unsigned long long)pqcw_tm_energest_us(ENERGEST_TYPE_CRYPTO),
         (unsigned long long)crypto_cycles);
#if PQCW_DIAG
  printf("PQCW_DIAG id=%u tag=%s ip_recv=%lu ip_sent=%lu ip_fwd=%lu ip_drop=%lu"
         " udp_recv=%lu udp_sent=%lu udp_drop=%lu qbuf_free=%u\n",
         node_id, tag, (unsigned long)uip_stat.ip.recv, (unsigned long)uip_stat.ip.sent,
         (unsigned long)uip_stat.ip.forwarded, (unsigned long)uip_stat.ip.drop,
         (unsigned long)uip_stat.udp.recv, (unsigned long)uip_stat.udp.sent,
         (unsigned long)uip_stat.udp.drop, (unsigned)queuebuf_numfree());
#endif
}
