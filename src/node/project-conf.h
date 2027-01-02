/* Contiki-NG configuration of the pqc-wsn node (see Makefile for PQCW_* flags). */
#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

/* Energest with a calibrated CRYPTO state (docs/ARCHITECTURE.md, 2.5). */
#define ENERGEST_CONF_ON 1
#define ENERGEST_CONF_PLATFORM_ADDITIONS ENERGEST_TYPE_CRYPTO

/* Link statistics: ETX/RSSI for the controller. */
#define LINK_STATS_CONF_PACKET_COUNTERS 1

/* Default IPv6 buffer and link MTU (1280 B); the RAW datagram size
   (PQF_RAW_MAX_DGRAM = 1200 B UDP payload) leaves room for RPL extension
   headers, which RPL-Lite refuses to add beyond UIP_LINK_MTU. */

/* Queue buffers are always set explicitly: the Cooja platform silently raises
   the stock Contiki-NG default (8, os/contiki-default-conf.h) to 64
   (arch/platform/cooja/contiki-conf.h), which no constrained device has. */
#if defined(PQCW_QBUF_NUM)
/* Experiment D: buffer sensitivity (QUEUEBUF_CONF_NUM = 32 or 64), with
   reassembly fragment buffers scaled to match. */
#define QUEUEBUF_CONF_NUM PQCW_QBUF_NUM
#define SICSLOWPAN_CONF_FRAGMENT_BUFFERS PQCW_QBUF_NUM
#elif PQCW_QBUF_STOCK
/* Experiment B: stock Contiki-NG limits for every system. */
#define QUEUEBUF_CONF_NUM 8
#elif !PQCW_CFG_SELECTIVE && (PQCW_CFG_PROTO != 2)
/* Standard 6LoWPAN PQC baselines (a, b): a 1280-byte datagram needs ~14
   fragments. Stock QUEUEBUF_CONF_NUM = 8 drops any datagram needing more
   than 7 fragments (os/net/ipv6/sicslowpan.c); the fair configuration uses
   24 queue buffers and 32 reassembly fragment buffers. Classical (proto 2)
   needs at most 2-3 fragments and uses the stock 8 queue buffers below. */
#define QUEUEBUF_CONF_NUM 24
#define SICSLOWPAN_CONF_FRAGMENT_BUFFERS 32
#else
/* PQ-Frag (c, d, hybrid) and classical RAW: fit the stock 8 queue buffers. */
#define QUEUEBUF_CONF_NUM 8
#endif

#if PQCW_TSCH
/* Orchestra (BUILD_WITH_ORCHESTRA) disables the 6TiSCH minimal schedule and
   installs its own callbacks; default rules: EB per time source,
   unicast per neighbor (RPL non-storing), default common. */
#define TSCH_CONF_AUTOSTART 0
#if PQCW_FIX47
/* Phase 4.7a: default Orchestra rules with the RPL non-storing unicast rule
   patched by contiki-ng/contiki-ng PR #3355 (orchestra-rule-unicast-rpl-ns-pr3355.c).
   Slotframe lengths (EB 397, unicast 17, common 31) and receiver-based mode
   unchanged. */
struct orchestra_rule;
extern struct orchestra_rule eb_per_time_source, unicast_per_neighbor_rpl_ns_pr3355, default_common;
#define ORCHESTRA_CONF_RULES { &eb_per_time_source, &unicast_per_neighbor_rpl_ns_pr3355, &default_common }
#endif
#if defined(PQCW_EPH) && PQCW_EPH
/* Phase 4.7b Stage 1: fragmentation-aware ephemeral cells (pqcw-eph.c,
   docs/ARCHITECTURE.md Section 2.6). The callback lets Orchestra bind every
   frame first and re-binds eligible PQ-Frag frames to slotframe 3 (17 slots). */
#define TSCH_CALLBACK_PACKET_READY pqcw_eph_packet_ready
#define TSCH_SCHEDULE_CONF_MAX_LINKS 64
#endif
#define IEEE802154_CONF_PANID 0x81a5
#if PQCW_DIAG
/* Phase 4.7a diagnosis: log Orchestra neighbour add/remove (pqc-node.c), then
   run orchestra_callback_neighbor_updated. */
#define NETSTACK_CONF_DS6_NEIGHBOR_UPDATED_CALLBACK pqcw_diag_nbr_updated
#endif
/* Phase 4.6: count TSCH leaves (pqc-node.c), then run the default handler. */
#define TSCH_CALLBACK_LEAVING_NETWORK pqcw_net_tsch_leave
#endif

/* Phase 4.6: count RPL parent switches (pqc-node.c); with TSCH the handler
   then runs the default tsch_rpl_callback_parent_switch. */
#define RPL_CALLBACK_PARENT_SWITCH pqcw_net_parent_switch

#if PQCW_DIAG
/* Experiment D diagnosis build: uIP drop counters (printed in PQCW_DIAG
   lines) and verbose RPL / 6LoWPAN / MAC logs (SRH insertion, fragment
   reassembly and queue buffer allocation). */
#define UIP_CONF_STATISTICS 1
#define LOG_CONF_LEVEL_RPL LOG_LEVEL_INFO
#define LOG_CONF_LEVEL_IPV6 LOG_LEVEL_WARN
#define LOG_CONF_LEVEL_6LOWPAN LOG_LEVEL_INFO
#define LOG_CONF_LEVEL_MAC LOG_LEVEL_WARN
#else
#define LOG_CONF_LEVEL_RPL LOG_LEVEL_WARN
#define LOG_CONF_LEVEL_IPV6 LOG_LEVEL_WARN
#define LOG_CONF_LEVEL_6LOWPAN LOG_LEVEL_WARN
#define LOG_CONF_LEVEL_MAC LOG_LEVEL_WARN
#endif
#define LOG_CONF_LEVEL_FRAMER LOG_LEVEL_WARN
#define LOG_CONF_LEVEL_TCPIP LOG_LEVEL_WARN

#endif /* PROJECT_CONF_H_ */
