/*
 * pqc-wsn Contiki-NG node: authenticated post-quantum key establishment
 * between an initiator and the RPL root / base station (node 1) for the
 * configured experimental system (see Makefile).
 *
 *   handshake step (real PQClean crypto)
 *     -> calibrated CPU wait: pqm4 cycles / f_cpu, accounted as ENERGEST_TYPE_CRYPTO
 *     -> transport: RAW (<= 1200-byte datagrams, whole-message retransmission)
 *                   or PQ-Frag SELECTIVE (k-frame blocks, NACK bitmap)
 *
 * Roles and scenario parameters are set at run time through the serial line
 * (written by the Cooja test script, scripts/gen_csc.py), so one firmware per
 * system and MAC serves every topology and experiment:
 *
 *   init              this node is the initiator
 *   stab <s>          stabilisation delay after the root became reachable
 *   rekey <n> <gap_s> run n sequential handshakes, gap_s apart
 *   fix <0|1|2>       adaptive system: override the controller's level
 *   batt <e0> <step>  adaptive system: controller battery input (J) for
 *                     handshake i is e0 - i * step (time-compressed trace)
 *   restart <n>       restart a handshake up to n times if M2 never arrives
 *   atk <mode>        act as on-path adversary (pqcw-attack.h)
 *   tm <tag>          print a PQCW_TM telemetry snapshot
 *
 * Output lines: PQCW_BOOT, PQCW_READY, PQCW_START, PQCW_CTRL, PQCW_HS,
 * PQCW_DONE_ALL, PQCW_TM, PQCW_ERR, PQCW_ATK.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "contiki.h"
#include "dev/serial-line.h"
#include "lib/random.h"
#include "net/ipv6/simple-udp.h"
#include "net/link-stats.h"
#include "net/netstack.h"
#include "net/queuebuf.h"
#include "net/routing/routing.h"
#include "net/routing/rpl-lite/rpl.h"
#include "sys/energest.h"
#include "sys/node-id.h"

#include "adaptive/controller.h"
#include "adaptive/policy.h"
#include "adaptive/ratelimit.h"
#include "crypto/drbg.h"
#include "crypto/handshake.h"
#include "crypto/pqc_cost.h"
#include "pqcw-attack.h"
#include "pqcw-telemetry.h"
#include "transport/pqfrag.h"

/* ------------------------------------------------------------------ */
/* Experiment parameters                                                */
/* ------------------------------------------------------------------ */
#define PQCW_RESPONDER_ID 1
#define PQCW_UDP_PORT 61617 /* 0xF0B1: 4-bit compressible by 6LoWPAN NHC */

#define F_CPU_HZ 64000000u  /* calibrated Cortex-M4F reference clock */
#define EPS_PM 0u           /* wait states: sensitivity applied in the analysis */
#define AVAIL 104u          /* 6LoWPAN payload per frame (long addresses) */
#define HC_RESERVE 40u      /* compressed IPv6/RPL/UDP header reserve */
#define MAX_ROUNDS 8u

#if PQCW_TSCH
#define STAB_DEFAULT_S 30u
#define HS_DEADLINE_S 900u
#define RESTART_S 120u
#define RTO_BASE_MS 4000u
#define FRAME_MS 400u
#define GAP_MS 8000u
#define PACE_MS_PER_FRAME 0u
#else
#define STAB_DEFAULT_S 15u
#define HS_DEADLINE_S 300u
#define RESTART_S 20u
#define RTO_BASE_MS 1000u
#define FRAME_MS 25u
#define GAP_MS 1500u
#define PACE_MS_PER_FRAME 8u
#endif

#define MS2TICKS(ms) ((clock_time_t)(((uint32_t)(ms) * CLOCK_SECOND + 999u) / 1000u))
#define LVL_BITS(l) ((l) == 0 ? 512u : (l) == 1 ? 768u : 1024u)

/* ------------------------------------------------------------------ */
/* State                                                                */
/* ------------------------------------------------------------------ */
static struct simple_udp_connection udp;
static uip_ipaddr_t peer_addr;
static int have_peer;
static int role_initiator;

static pqcw_policy_t policy;
static pqcw_ctrl_t ctrl;
static pqcw_rl_t rl;

static uint8_t own_sk[PQCW_SIG_SK_LEN > PQCW_KEM_SK_MAX ? PQCW_SIG_SK_LEN : PQCW_KEM_SK_MAX];
static uint8_t own_pk[PQCW_KEM_PK_MAX > PQCW_SIG_PK_LEN ? PQCW_KEM_PK_MAX : PQCW_SIG_PK_LEN];
static uint8_t peer_pk[sizeof(own_pk)];
static uint8_t tmp_sk[sizeof(own_sk)];
static uint16_t peer_pk_id;

static pqcw_hs_t hs;
static uint8_t hs_out[PQCW_HS_MSG_MAX];
static size_t hs_out_len;
static uint8_t msg_in[PQCW_HS_MSG_MAX];
static uint16_t msg_in_len;

static pqf_tx_t tx;
static pqf_rx_t rx;
static uint8_t dgram[PQF_MAX_DGRAM];
static uint8_t fbuf[64];
static uint8_t next_msg_id = 1;
static uint8_t k_span = PQCW_CFG_K;

/* Scenario (serial-configured). */
static uint32_t stab_s = STAB_DEFAULT_S;
static uint16_t rekey_n = 1, rekey_gap_s = 0;
static int fix_level = -1;
static uint32_t batt_e0_j, batt_step_j;
static uint8_t restarts_max;

/* Per-session accounting. */
static uint64_t crypto_cycles;            /* cumulative */
static uint64_t cyc0;
static uint32_t txb0, rxb0, rounds0;
static uint32_t tx_rounds_total, nack_tx, nack_rx, ignored_in, hs_errors;
static uint32_t nack_tx0, nack_rx0;
static clock_time_t t_start, t_done;
static uint8_t hs_level, lvl0;
static int hs_finished;
static uint8_t rejects, restarts;
static uint16_t seq;

enum { PA_NONE = 0, PA_SEND, PA_REPORT };
static int post_action;
static int cpu_busy;
static int msg_pending;

static process_event_t EV_START, EV_MSG, EV_TX_EVENT;
static struct etimer cpu_et, pace_et, rto_et, deadline_et, restart_et, rekey_et;
static struct ctimer gap_ct;

PROCESS(pqcw_main_process, "pqcw main");
PROCESS(pqcw_proto_process, "pqcw protocol");
AUTOSTART_PROCESSES(&pqcw_main_process, &pqcw_proto_process);

/* ------------------------------------------------------------------ */
/* Keys                                                                 */
/* ------------------------------------------------------------------ */
static int is_responder(void) { return node_id == PQCW_RESPONDER_ID; }
static int is_initiator(void) { return role_initiator; }

/* Simulated out-of-band provisioning: any node's public key is derivable. */
static const uint8_t *lookup_peer(uint16_t id, void *arg) {
  (void)arg;
  if(id == 0 || id == node_id) {
    return NULL;
  }
  if(peer_pk_id != id) {
    if(PQCW_CFG_PROTO == PQCW_PROTO_KEM_AUTH) {
      pqcw_provision_kem((pqcw_level_t)policy.static_level, id, peer_pk, tmp_sk);
    } else {
      pqcw_provision_sig(id, peer_pk, tmp_sk);
    }
    memset(tmp_sk, 0, sizeof(tmp_sk));
    peer_pk_id = id;
  }
  return peer_pk;
}

static void provision_self(void) {
  if(PQCW_CFG_PROTO == PQCW_PROTO_KEM_AUTH) {
    pqcw_provision_kem((pqcw_level_t)policy.static_level, node_id, own_pk, own_sk);
  } else {
    pqcw_provision_sig(node_id, own_pk, own_sk);
  }
}

static void hs_setup(void) {
  pqcw_hs_cfg_t c;
  memset(&c, 0, sizeof(c));
  c.proto = (pqcw_proto_t)PQCW_CFG_PROTO;
  c.role = is_initiator() ? PQCW_ROLE_INITIATOR : PQCW_ROLE_RESPONDER;
  c.self_id = node_id;
  c.peer_id = PQCW_RESPONDER_ID;
  c.policy = &policy;
  c.own_sk = own_sk;
  c.own_pk = own_pk;
  c.lookup = lookup_peer;
  pqcw_hs_clear(&hs);
  pqcw_hs_init(&hs, &c);
}

/* ------------------------------------------------------------------ */
/* Reporting                                                            */
/* ------------------------------------------------------------------ */
static void session_begin(void) {
  t_start = clock_time();
  hs_finished = 0;
  rejects = 0;
  cyc0 = crypto_cycles;
  txb0 = pqcw_tm.app_tx_bytes;
  rxb0 = pqcw_tm.app_rx_bytes;
  rounds0 = tx_rounds_total;
  nack_tx0 = nack_tx;
  nack_rx0 = nack_rx;
}

static void report_hs(const char *status) {
  t_done = clock_time();
  hs_finished = 1;
  printf("PQCW_HS id=%u role=%s cfg=%s mac=%s seq=%u status=%s level=%u lvl0=%u k=%u lat_ms=%lu"
         " sid=%u rejects=%u restarts=%u ignored=%lu errors=%lu rounds=%lu nack_tx=%lu nack_rx=%lu"
         " crypto_cycles=%llu app_tx_bytes=%lu app_rx_bytes=%lu\n",
         node_id, is_initiator() ? "I" : "R", PQCW_CFG_NAME, PQCW_MAC_NAME, seq, status,
         LVL_BITS(hs.level), LVL_BITS(lvl0), PQCW_CFG_SELECTIVE ? k_span : 0u,
         (unsigned long)((t_done - t_start) * 1000u / CLOCK_SECOND), hs.session_id, rejects,
         restarts, (unsigned long)ignored_in, (unsigned long)hs_errors,
         (unsigned long)(tx_rounds_total - rounds0), (unsigned long)(nack_tx - nack_tx0),
         (unsigned long)(nack_rx - nack_rx0), (unsigned long long)(crypto_cycles - cyc0),
         (unsigned long)(pqcw_tm.app_tx_bytes - txb0),
         (unsigned long)(pqcw_tm.app_rx_bytes - rxb0));
}

/* ------------------------------------------------------------------ */
/* Transport                                                            */
/* ------------------------------------------------------------------ */
static uint8_t frames_per_block(void) {
  if(PQCW_CFG_SELECTIVE) {
    return k_span;
  }
  /* RAW: fragments of a full datagram */
  return (uint8_t)(1u + (tx.block_payload + PQF_HDR_LEN + 8u + 95u) / 96u);
}

static void udp_out(const uint8_t *buf, size_t len) {
  simple_udp_sendto(&udp, buf, (uint16_t)len, &peer_addr);
  pqcw_tm.app_tx_dgrams++;
  pqcw_tm.app_tx_bytes += (uint32_t)len;
}

static void feedback_out(const uint8_t *buf, size_t len) {
  if((buf[0] >> 4) == PQF_T_NACK) {
    nack_tx++;
  }
  udp_out(buf, len);
}

static void tx_start(void) {
  uint16_t bp = PQCW_CFG_SELECTIVE ? pqf_block_payload(k_span, AVAIL, HC_RESERVE)
                                   : pqf_block_payload(0, AVAIL, HC_RESERVE);
  etimer_stop(&rto_et);
  if(pqf_tx_start(&tx, PQCW_CFG_SELECTIVE ? PQF_MODE_SELECTIVE : PQF_MODE_RAW, hs.session_id,
                  next_msg_id, hs_out, (uint16_t)hs_out_len, bp, MAX_ROUNDS) != 0) {
    printf("PQCW_ERR id=%u tx_start len=%u\n", node_id, (unsigned)hs_out_len);
    return;
  }
  next_msg_id = (uint8_t)((next_msg_id % 13u) + 1u); /* 1..13; 14/15 never used */
  process_post(&pqcw_proto_process, EV_TX_EVENT, NULL);
}

/* Sends the next pending block if the MAC queue has room; else re-arms pacing. */
static void tx_pump(void) {
  size_t n;
  uint8_t need = (uint8_t)(frames_per_block() + 2u);
  if(tx.state != PQF_TX_SENDING || !have_peer) {
    return;
  }
  if(queuebuf_numfree() < need) {
    etimer_set(&pace_et, MS2TICKS(10));
    return;
  }
  n = pqf_tx_next(&tx, dgram, sizeof(dgram));
  if(n > 0) {
    udp_out(dgram, n);
    etimer_set(&pace_et, MS2TICKS(PACE_MS_PER_FRAME * frames_per_block() + 1u));
  } else {
    etimer_set(&rto_et, MS2TICKS(pqf_tx_timeout_ms(&tx, RTO_BASE_MS,
                                                  FRAME_MS * frames_per_block())));
  }
}

static void gap_timeout(void *p) {
  size_t fl;
  (void)p;
  if(pqf_rx_on_gap_timeout(&rx, fbuf, sizeof(fbuf), &fl) == PQF_EV_FEEDBACK && fl) {
    feedback_out(fbuf, fl);
  }
}

static void udp_rx(struct simple_udp_connection *c, const uip_ipaddr_t *sender_addr,
                   uint16_t sender_port, const uip_ipaddr_t *receiver_addr,
                   uint16_t receiver_port, const uint8_t *data, uint16_t datalen) {
  uint8_t type, mid;
  uint16_t sid;
  size_t fl = 0;
  int ev;
  (void)c; (void)sender_port; (void)receiver_addr; (void)receiver_port;

  pqcw_tm.app_rx_dgrams++;
  pqcw_tm.app_rx_bytes += datalen;
  if(pqf_peek(data, datalen, &type, &sid, &mid) != 0) {
    return;
  }
  if(!have_peer) {
    uip_ipaddr_copy(&peer_addr, sender_addr);
    have_peer = 1;
  }
  if(type == PQF_T_DATA) {
    ev = pqf_rx_on_block(&rx, data, datalen, fbuf, sizeof(fbuf), &fl);
    if(fl > 0) {
      /* Feedback goes to the block's sender (normally the peer). */
      if((fbuf[0] >> 4) == PQF_T_NACK) {
        nack_tx++;
      }
      simple_udp_sendto(&udp, fbuf, (uint16_t)fl, sender_addr);
      pqcw_tm.app_tx_dgrams++;
      pqcw_tm.app_tx_bytes += (uint32_t)fl;
    }
    if(PQCW_CFG_SELECTIVE && rx.state == PQF_RX_RECEIVING) {
      ctimer_set(&gap_ct, MS2TICKS(GAP_MS), gap_timeout, NULL);
    }
    if(ev == PQF_EV_COMPLETE) {
      ctimer_stop(&gap_ct);
      process_post(&pqcw_proto_process, EV_MSG, NULL);
    }
  } else {
    if(type == PQF_T_NACK) {
      nack_rx++;
    }
    ev = pqf_tx_on_feedback(&tx, data, datalen);
    if(ev == PQF_EV_DONE || ev == PQF_EV_RESEND) {
      process_post(&pqcw_proto_process, EV_TX_EVENT, NULL);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Handshake driving                                                    */
/* ------------------------------------------------------------------ */
/* Converts the cycles charged by the last step into simulated CPU time. */
static void cpu_wait_then(int action) {
  uint64_t cyc = pqcw_cost_take_pending();
  uint64_t us = pqcw_cost_cycles_to_us(cyc, F_CPU_HZ, EPS_PM);
  crypto_cycles += cyc;
  post_action = action;
  cpu_busy = 1;
  if(us == 0) {
    process_post(&pqcw_proto_process, PROCESS_EVENT_CONTINUE, &cpu_et);
    return;
  }
  ENERGEST_ON(ENERGEST_TYPE_CRYPTO);
  etimer_set(&cpu_et, (clock_time_t)((us * CLOCK_SECOND + 999999u) / 1000000u));
}

static void stop_transport(void) {
  etimer_stop(&rto_et);
  etimer_stop(&pace_et);
}

static void finish_session(const char *status) {
  if(hs_finished) {
    return;
  }
  report_hs(status);
  etimer_stop(&deadline_et);
  etimer_stop(&restart_et);
  if(is_initiator()) {
    stop_transport();
    if(seq + 1u < rekey_n) {
      etimer_set(&rekey_et, (clock_time_t)rekey_gap_s * CLOCK_SECOND + 1);
    } else {
      printf("PQCW_DONE_ALL id=%u n=%u\n", node_id, rekey_n);
    }
  }
}

static void handle_result(int r) {
  switch(r) {
  case PQCW_HS_SEND:
  case PQCW_HS_SEND_DONE:
  case PQCW_HS_RETRY:
  case PQCW_HS_REJECT:
    if(r == PQCW_HS_RETRY) {
      rejects++;
      if(PQCW_CFG_ADAPTIVE) {
        pqcw_ctrl_on_reject(&ctrl, hs_level, hs.level);
      }
      hs_level = hs.level;
    }
    cpu_wait_then(PA_SEND);
    break;
  case PQCW_HS_DONE:
    cpu_wait_then(PA_REPORT);
    break;
  case PQCW_HS_IGNORED:
    ignored_in++;
    break;
  default:
    hs_errors++;
    printf("PQCW_ERR id=%u hs_result=%d state=%d sid=%u\n", node_id, r, (int)hs.state,
           hs.session_id);
    if(!is_initiator()) {
      finish_session("FAIL");
    }
    break;
  }
}

static void controller_decide(void) {
  pqcw_ctrl_in_t in;
  pqcw_ctrl_out_t out;
  const struct link_stats *ls = NULL;
  uint32_t elapsed_ms = (uint32_t)(clock_time() * 1000u / CLOCK_SECOND);
  uint32_t tx_ms = pqcw_tm_energest_ms(ENERGEST_TYPE_TRANSMIT);
  const uint64_t e0_mj = 25920000u; /* 2 x AA, 2400 mAh at 3 V */
  uint64_t used_mj = ((uint64_t)tx_ms * 15u + (uint64_t)pqcw_tm_energest_ms(ENERGEST_TYPE_LISTEN) * 14u +
                      (uint64_t)pqcw_tm_energest_ms(ENERGEST_TYPE_CRYPTO) * 10u) / 1000u;

  if(curr_instance.used && curr_instance.dag.preferred_parent) {
    ls = link_stats_from_lladdr(rpl_neighbor_get_lladdr(curr_instance.dag.preferred_parent));
  }
  if(batt_e0_j > 0) {
    uint64_t dec = (uint64_t)seq * batt_step_j;
    in.e_rem_mj = (uint32_t)((dec < batt_e0_j ? batt_e0_j - dec : 1u) * 1000u);
  } else {
    in.e_rem_mj = (uint32_t)(e0_mj - (used_mj < e0_mj ? used_mj : e0_mj));
  }
  in.t_life_rem_s = 31536000u; /* one-year lifetime goal */
  in.dc_pm = (uint16_t)(elapsed_ms ? (uint64_t)tx_ms * 1000u / elapsed_ms : 0);
  in.etx_x128 = (ls && ls->etx) ? ls->etx : LINK_STATS_ETX_DIVISOR;
  in.rssi_dbm = (ls && ls->rssi != LINK_STATS_RSSI_UNKNOWN) ? ls->rssi : -70;
  pqcw_ctrl_decide(&ctrl, &in, &out);
  if(fix_level >= 0) {
    out.level = (uint8_t)fix_level;
  }
  hs_level = out.level;
  k_span = out.k;
  printf("PQCW_CTRL id=%u seq=%u etx_x128=%u rssi=%d dc_pm=%u e_rem_mj=%lu -> level=%u k=%u"
         " t_rk_s=%lu e_hs_uj=%lu fixed=%d\n", node_id, seq, in.etx_x128, in.rssi_dbm, in.dc_pm,
         (unsigned long)in.e_rem_mj, LVL_BITS(out.level), out.k, (unsigned long)out.t_rk_s,
         (unsigned long)out.e_hs_uj, fix_level);
}

static int start_session(int fresh) {
  uint8_t sidb[2];
  int r;
  if(fresh) {
    if(PQCW_CFG_ADAPTIVE) {
      controller_decide();
    } else {
      hs_level = PQCW_CFG_LEVEL;
    }
    lvl0 = hs_level;
    restarts = 0;
    session_begin();
    etimer_set(&deadline_et, (clock_time_t)HS_DEADLINE_S * CLOCK_SECOND);
    printf("PQCW_START id=%u seq=%u level=%u k=%u\n", node_id, seq, LVL_BITS(hs_level),
           PQCW_CFG_SELECTIVE ? k_span : 0u);
  }
  stop_transport();
  hs_setup();
  PQCLEAN_randombytes(sidb, 2);
  r = pqcw_hs_start(&hs, (pqcw_level_t)hs_level, pqcw_get16(sidb), hs_out, sizeof(hs_out),
                    &hs_out_len);
  handle_result(r);
  return r;
}

static void process_message(void) {
  const uint8_t *m = pqf_rx_msg(&rx, &msg_in_len);
  pqcw_hdr_t h;
  int r;
  if(m == NULL) {
    return;
  }
  memcpy(msg_in, m, msg_in_len);
  pqf_rx_release(&rx);
  if(pqcw_hdr_read(msg_in, msg_in_len, &h) != 0) {
    return;
  }
  if(is_responder() && (h.type == PQCW_T_KA_INIT || h.type == PQCW_T_SIG_INIT)) {
    if(!pqcw_rl_allow(&rl, pqcw_get16(msg_in + PQCW_HDR_LEN), (uint32_t)clock_seconds())) {
      printf("PQCW_RL id=%u dropped INIT\n", node_id);
      return;
    }
    if(hs.state != PQCW_ST_IDLE || h.session_id != hs.session_id) {
      hs_setup();
      lvl0 = h.level;
      session_begin();
    }
    hs_level = h.level;
  }
  r = pqcw_hs_input(&hs, msg_in, msg_in_len, hs_out, sizeof(hs_out), &hs_out_len);
  /* A message accepted by the handshake implicitly acknowledges the last
     message sent; ignored or invalid input (e.g. a forged reject) does not. */
  if(r != PQCW_HS_IGNORED && r >= 0 && (tx.state == PQF_TX_SENDING || tx.state == PQF_TX_WAIT_FB)) {
    tx.state = PQF_TX_DONE;
    stop_transport();
  }
  if(r != PQCW_HS_IGNORED && r >= 0) {
    etimer_stop(&restart_et);
  }
  handle_result(r);
}

/* ------------------------------------------------------------------ */
/* Processes                                                            */
/* ------------------------------------------------------------------ */
PROCESS_THREAD(pqcw_proto_process, ev, data)
{
  int r;
  PROCESS_BEGIN();

  while(1) {
    PROCESS_WAIT_EVENT();

    if(ev == EV_START && is_initiator()) {
      seq = 0;
      start_session(1);

    } else if(ev == PROCESS_EVENT_TIMER && data == &rekey_et) {
      seq++;
      start_session(1);

    } else if(ev == EV_MSG) {
      if(cpu_busy) {
        msg_pending = 1;
      } else {
        process_message();
      }

    } else if((ev == PROCESS_EVENT_TIMER || ev == PROCESS_EVENT_CONTINUE) && data == &cpu_et) {
      ENERGEST_OFF(ENERGEST_TYPE_CRYPTO);
      cpu_busy = 0;
      if(post_action == PA_SEND) {
        tx_start();
      } else if(post_action == PA_REPORT) {
        finish_session("OK");
      }
      post_action = PA_NONE;
      if(msg_pending) {
        msg_pending = 0;
        process_message();
      }

    } else if(ev == PROCESS_EVENT_TIMER && data == &pace_et) {
      tx_pump();

    } else if(ev == PROCESS_EVENT_TIMER && data == &rto_et) {
      r = pqf_tx_on_timeout(&tx);
      if(r == PQF_EV_RESEND) {
        tx_rounds_total++;
        tx_pump();
      } else if(r == PQF_EV_FAILED && is_initiator() && !hs_finished) {
        finish_session("FAIL_TX");
      }

    } else if(ev == EV_TX_EVENT) {
      if(tx.state == PQF_TX_SENDING) {
        etimer_stop(&rto_et);
        if(tx.round > 0 && tx.round_blocks == 0) {
          tx_rounds_total++;
        }
        tx_pump();
      } else if(tx.state == PQF_TX_DONE) {
        stop_transport();
        if(is_initiator() && pqcw_hs_established(&hs)) {
          finish_session("OK");
        } else if(is_initiator() && restarts < restarts_max && !hs_finished) {
          /* M1 delivered: wait for M2, restart the handshake if it never comes. */
          etimer_set(&restart_et, (clock_time_t)RESTART_S * CLOCK_SECOND);
        }
      }

    } else if(ev == PROCESS_EVENT_TIMER && data == &restart_et) {
      if(is_initiator() && !hs_finished && !pqcw_hs_established(&hs)) {
        restarts++;
        printf("PQCW_RESTART id=%u seq=%u n=%u\n", node_id, seq, restarts);
        start_session(0);
      }

    } else if(ev == PROCESS_EVENT_TIMER && data == &deadline_et) {
      if(is_initiator() && !hs_finished) {
        finish_session("FAIL_DEADLINE");
      }
    }
  }
  PROCESS_END();
}

static void serial_command(const char *line) {
  char *end;
  if(strncmp(line, "tm ", 3) == 0) {
    pqcw_tm_print(line + 3, crypto_cycles);
  } else if(strcmp(line, "init") == 0) {
    role_initiator = 1;
  } else if(strncmp(line, "stab ", 5) == 0) {
    stab_s = (uint32_t)strtoul(line + 5, NULL, 10);
  } else if(strncmp(line, "rekey ", 6) == 0) {
    rekey_n = (uint16_t)strtoul(line + 6, &end, 10);
    rekey_gap_s = (uint16_t)strtoul(end, NULL, 10);
  } else if(strncmp(line, "fix ", 4) == 0) {
    fix_level = (int)strtol(line + 4, NULL, 10);
  } else if(strncmp(line, "batt ", 5) == 0) {
    batt_e0_j = (uint32_t)strtoul(line + 5, &end, 10);
    batt_step_j = (uint32_t)strtoul(end, NULL, 10);
  } else if(strncmp(line, "restart ", 8) == 0) {
    restarts_max = (uint8_t)strtoul(line + 8, NULL, 10);
  } else if(strncmp(line, "atk ", 4) == 0) {
    pqcw_atk_enable((uint8_t)strtoul(line + 4, NULL, 10), PQCW_UDP_PORT);
    printf("PQCW_ATK id=%u enabled mode=%s\n", node_id, line + 4);
  }
}

PROCESS_THREAD(pqcw_main_process, ev, data)
{
  static struct etimer et;
  static int ready;
  uint8_t seed[12];
  PROCESS_BEGIN();

  EV_START = process_alloc_event();
  EV_MSG = process_alloc_event();
  EV_TX_EVENT = process_alloc_event();

  /* Deterministic per-node DRBG seeded from the Cooja simulation seed. */
  seed[0] = (uint8_t)(node_id >> 8);
  seed[1] = (uint8_t)node_id;
  for(int i = 0; i < 5; i++) {
    uint16_t v = random_rand();
    seed[2 + 2 * i] = (uint8_t)(v >> 8);
    seed[3 + 2 * i] = (uint8_t)v;
  }
  pqcw_drbg_seed(seed, sizeof(seed));

  pqcw_policy_default(&policy);
  pqcw_ctrl_init(&ctrl, &policy, NULL);
  pqcw_rl_init(&rl, 60, policy.rate_max, 8);
  pqf_rx_init(&rx, PQCW_CFG_SELECTIVE ? PQF_MODE_SELECTIVE : PQF_MODE_RAW);
  pqcw_tm_init();
  simple_udp_register(&udp, PQCW_UDP_PORT, NULL, PQCW_UDP_PORT, udp_rx);

  if(is_responder()) {
    provision_self();
    NETSTACK_ROUTING.root_start();
    hs_setup();
  }
#if PQCW_TSCH
  NETSTACK_MAC.on();
#endif
  printf("PQCW_BOOT id=%u cfg=%s mac=%s queuebuf=%u\n", node_id, PQCW_CFG_NAME, PQCW_MAC_NAME,
         (unsigned)QUEUEBUF_NUM);

  etimer_set(&et, CLOCK_SECOND);
  while(1) {
    PROCESS_WAIT_EVENT();
    if(ev == serial_line_event_message && data != NULL) {
      int was_init = role_initiator;
      serial_command((const char *)data);
      if(role_initiator && !was_init) {
        provision_self();
      }
    } else if(ev == PROCESS_EVENT_TIMER && data == &et) {
      if(role_initiator && !ready) {
        if(NETSTACK_ROUTING.node_is_reachable() && NETSTACK_ROUTING.get_root_ipaddr(&peer_addr)) {
          ready = 1;
          have_peer = 1;
          printf("PQCW_READY id=%u stab_s=%lu\n", node_id, (unsigned long)stab_s);
          etimer_set(&et, (clock_time_t)stab_s * CLOCK_SECOND + 1);
          continue;
        }
        etimer_set(&et, CLOCK_SECOND);
      } else if(role_initiator && ready == 1) {
        ready = 2;
        process_post(&pqcw_proto_process, EV_START, NULL);
      } else if(!role_initiator) {
        etimer_set(&et, CLOCK_SECOND);
      }
    }
  }
  PROCESS_END();
}
