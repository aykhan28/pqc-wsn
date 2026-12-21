#include "pqcw-attack.h"

#include <stdio.h>
#include <string.h>

#include "contiki.h"
#include "net/ipv6/simple-udp.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uipbuf.h"
#include "net/netstack.h"
#include "sys/node-id.h"

#include "common/pqcw.h"
#include "transport/pqfrag.h"

pqcw_atk_stats_t pqcw_atk_stats;

static uint8_t atk_mode;
static uint16_t atk_port;
static struct simple_udp_connection atk_udp;

/* Pending forged reject (built from the observed M1, sent outside the
   IPv6 output path because uip_buf is in use there). */
static uip_ipaddr_t fr_dst;
static uint16_t fr_sid, fr_epoch;
static uint8_t fr_static_level;

PROCESS(pqcw_atk_process, "pqcw attacker");

/* RFC 1624 incremental checksum update for one changed 16-bit word. */
static uint16_t csum_update(uint16_t hc, uint16_t m_old, uint16_t m_new) {
  uint32_t s = (uint16_t)~hc + (uint16_t)~m_old + (uint32_t)m_new;
  s = (s & 0xFFFFu) + (s >> 16);
  s = (s & 0xFFFFu) + (s >> 16);
  return (uint16_t)~s;
}

static enum netstack_ip_action atk_output(const linkaddr_t *localdest) {
  uint8_t proto;
  uint8_t *udp;
  uint8_t *pl;
  uint16_t pl_len, csum, w_old, w_new;
  (void)localdest;

  if(atk_mode == PQCW_ATK_NONE) {
    return NETSTACK_IP_PROCESS;
  }
  udp = uipbuf_get_last_header(uip_buf, uip_len, &proto);
  if(udp == NULL || proto != UIP_PROTO_UDP || udp + 8 > uip_buf + uip_len) {
    return NETSTACK_IP_PROCESS;
  }
  if(pqcw_get16(udp + 2) != atk_port) {
    return NETSTACK_IP_PROCESS;
  }
  pl = udp + 8;
  pl_len = (uint16_t)(uip_buf + uip_len - pl);
  /* PQ-Frag DATA block 0 carrying a KA_INIT handshake header. */
  if(pl_len < PQF_HDR_LEN + PQCW_HDR_LEN || (pl[0] >> 4) != PQF_T_DATA || pl[4] != 0 ||
     (pl[PQF_HDR_LEN] & 0x0F) != PQCW_T_KA_INIT) {
    return NETSTACK_IP_PROCESS;
  }
  pqcw_atk_stats.m1_seen++;

  if((atk_mode & PQCW_ATK_TAMPER_SUITE) && pqcw_atk_stats.m1_tampered == 0) {
    uint16_t off = (uint16_t)(PQF_HDR_LEN + 1 + 8); /* suite byte, from the UDP header */
    uint16_t woff = (uint16_t)(off & ~1u);
    w_old = pqcw_get16(udp + woff);
    udp[off] = (uint8_t)(udp[off] & 0x3F); /* Le := ML-KEM-512 */
    w_new = pqcw_get16(udp + woff);
    csum = pqcw_get16(udp + 6);
    pqcw_put16(udp + 6, csum_update(csum, w_old, w_new));
    pqcw_atk_stats.m1_tampered++;
    printf("PQCW_ATK id=%u action=tamper_suite sid=%u\n", node_id,
           pqcw_get16(pl + PQF_HDR_LEN + 2));
  }
  if(atk_mode & PQCW_ATK_FORGE_REJECT) {
    uip_ipaddr_copy(&fr_dst, &UIP_IP_BUF->srcipaddr);
    fr_sid = pqcw_get16(pl + PQF_HDR_LEN + 2);
    fr_epoch = pqcw_get16(pl + PQF_HDR_LEN + 4);
    fr_static_level = (uint8_t)((pl[PQF_HDR_LEN + 1] >> 4) & 0x03);
    process_poll(&pqcw_atk_process);
  }
  return NETSTACK_IP_PROCESS;
}

static struct netstack_ip_packet_processor atk_processor = {
  .process_input = NULL,
  .process_output = atk_output,
};

PROCESS_THREAD(pqcw_atk_process, ev, data)
{
  static uint8_t buf[PQF_HDR_LEN + PQCW_HDR_LEN + 2];
  pqcw_hdr_t h;
  (void)data;
  PROCESS_BEGIN();
  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(ev == PROCESS_EVENT_POLL);
    /* PQ-Frag single-block DATA message (msg_id 14 is never used by the
       responder in these runs) carrying KA_REJECT(BELOW_FLOOR, ML-KEM-512). */
    buf[0] = (uint8_t)((PQF_T_DATA << 4) | PQF_F_END_OF_ROUND);
    pqcw_put16(buf + 1, fr_sid);
    buf[3] = (uint8_t)(14u << 4);
    buf[4] = 0;
    buf[5] = 1;
    h.type = PQCW_T_REJECT;
    h.level = PQCW_L512;
    h.static_level = fr_static_level;
    h.session_id = fr_sid;
    h.epoch = fr_epoch;
    pqcw_hdr_write(buf + PQF_HDR_LEN, &h);
    buf[PQF_HDR_LEN + PQCW_HDR_LEN] = PQCW_REJ_LEVEL_BELOW_FLOOR;
    buf[PQF_HDR_LEN + PQCW_HDR_LEN + 1] = PQCW_L512;
    simple_udp_sendto(&atk_udp, buf, sizeof(buf), &fr_dst);
    pqcw_atk_stats.rejects_forged++;
    printf("PQCW_ATK id=%u action=forge_reject sid=%u min_level=512\n", node_id, fr_sid);
  }
  PROCESS_END();
}

void pqcw_atk_enable(uint8_t mode, uint16_t udp_port) {
  static int registered;
  atk_mode = mode;
  atk_port = udp_port;
  if(!registered) {
    /* Same port as the protocol socket (uIP matches the remote port); the
       protocol socket is registered first, so it still receives all input. */
    simple_udp_register(&atk_udp, udp_port, NULL, udp_port, NULL);
    netstack_ip_packet_processor_add(&atk_processor);
    process_start(&pqcw_atk_process, NULL);
    registered = 1;
  }
}
