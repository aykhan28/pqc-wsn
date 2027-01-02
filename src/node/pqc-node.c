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

#include "adaptive/admission.h"
#include "adaptive/controller.h"
#include "adaptive/policy.h"
#include "adaptive/ratelimit.h"
#include "crypto/drbg.h"
#include "crypto/handshake.h"
#include "crypto/pqc_cost.h"
#include "pqcw-attack.h"
#include "pqcw-telemetry.h"
#include "transport/pqfrag.h"
#if PQCW_TSCH
#include "net/mac/tsch/tsch.h"
#include "net/mac/tsch/tsch-rpl.h"
#if PQCW_DIAG
#include "net/mac/tsch/tsch-queue.h"
#include "net/mac/tsch/tsch-slot-operation.h"
#include "net/mac/tsch/tsch-schedule.h"
#include "orchestra.h"
#endif
#endif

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
#define SLOT_LINGER_S 60u
#define SLOT_IDLE_S 300u
#else
#define STAB_DEFAULT_S 15u
#define HS_DEADLINE_S 300u
#define RESTART_S 20u
#define RTO_BASE_MS 1000u
#define FRAME_MS 25u
#define GAP_MS 1500u
#define PACE_MS_PER_FRAME 8u
#define SLOT_LINGER_S 10u
#define SLOT_IDLE_S 60u
#endif

#define MS2TICKS(ms) ((clock_time_t)(((uint32_t)(ms) * CLOCK_SECOND + 999u) / 1000u))
#define LVL_BITS(l) ((l) == 0 ? 512u : (l) == 1 ? 768u : 1024u)

/* ------------------------------------------------------------------ */
/* State                                                                */
/* ------------------------------------------------------------------ */
static struct simple_udp_connection udp;
static int role_initiator;

static pqcw_policy_t policy;
static pqcw_ctrl_t ctrl;
static pqcw_rl_t rl;

static uint8_t own_sk[PQCW_SIG_SK_LEN > PQCW_KEM_SK_MAX ? PQCW_SIG_SK_LEN : PQCW_KEM_SK_MAX];
static uint8_t own_pk[PQCW_KEM_PK_MAX > PQCW_SIG_PK_LEN ? PQCW_KEM_PK_MAX : PQCW_SIG_PK_LEN];
static uint8_t tmp_sk[sizeof(own_sk)];

static uint8_t msg_in[PQCW_HS_MSG_MAX];
static uint16_t msg_in_len;

static uint8_t dgram[PQF_MAX_DGRAM];
static uint8_t fbuf[64];

/* Phase 4.6 runtime options (serial commands; off by default, so that the
   Phase 4 / 4.5 behaviour is unchanged): PQ-Frag guard (pqfrag.h) and
   congestion-aware admission control (adaptive/admission.h). */
static uint8_t guard_on, adm_on;
static pqcw_adm_cfg_t adm_cfg;
static pqcw_adm_t adm;
/* Network health counters (RPL parent switches, TSCH leaves). */
static uint32_t net_psw, net_leave;
static clock_time_t net_last_switch;
/* Guard counters accumulated over finished transfers. */
static uint32_t g_fb_auth, g_fb_replay, g_fb_merged, g_fb_clipped;
static uint32_t g_rx_forged, g_rx_foreign, g_rx_evicted, g_rx_conflicts, g_rx_pooled;
static uint8_t next_msg_id = 1;
static uint8_t k_span = PQCW_CFG_K;

/* Scenario (serial-configured). */
static uint32_t stab_s = STAB_DEFAULT_S;
static uint16_t rekey_n = 1, rekey_gap_s = 0;
static int fix_level = -1;
static uint32_t batt_e0_j, batt_step_j;
static uint8_t restarts_max;
/* Experiment F (mesh): storm start, transport retries, background traffic. */
static int hold_go, retry_tx;
static uint32_t go_window_ms;
static uint16_t bg_period_s;
static struct etimer go_et;
static process_event_t PQCW_EV_GO;

/* Per-session accounting. */
static uint64_t crypto_cycles;            /* cumulative */
static uint32_t tx_rounds_total, nack_tx, nack_rx, ignored_in, hs_errors;
static uint16_t seq;

static int cpu_busy;

enum { PA_NONE = 0, PA_SEND, PA_REPORT };

/* One handshake session. The initiator uses slot 0 only; the responder
   (RPL root) serves up to PQCW_RESP_SLOTS concurrent initiators, one slot
   per peer address (Experiment F). With one slot the responder behaves as
   the single-session responder of Phase 4. */
#ifndef PQCW_RESP_SLOTS
#define PQCW_RESP_SLOTS 1
#endif
typedef struct {
  int used;
  uip_ipaddr_t peer_addr;
  int have_peer;
  clock_time_t last_active;
  clock_time_t done_at;
  pqcw_hs_t hs;
  /* Peer public key: the handshake keeps a pointer to it, so every
     concurrent session needs its own copy. */
  uint8_t peer_pk[PQCW_KEM_PK_MAX > PQCW_SIG_PK_LEN ? PQCW_KEM_PK_MAX : PQCW_SIG_PK_LEN];
  uint16_t peer_pk_id;
  uint8_t hs_out[PQCW_HS_MSG_MAX];
  size_t hs_out_len;
  pqf_tx_t tx;
  pqf_rx_t rx;
  struct etimer pace_et, rto_et;
  struct ctimer gap_ct;
  uint64_t cyc0;
  uint32_t txb0, rxb0, rounds0, nack_tx0, nack_rx0;
  clock_time_t t_start, t_done;
  uint8_t hs_level, lvl0;
  int hs_finished;
  uint8_t rejects, restarts;
  int post_action;
  int msg_pending;
} sess_t;
static sess_t sess[PQCW_RESP_SLOTS];
static sess_t *S = &sess[0];   /* session being processed */
static sess_t *cpu_owner;       /* session whose crypto step occupies the CPU */
static uint32_t slot_full_drops;

static process_event_t EV_START, EV_MSG, EV_TX_EVENT;
static struct etimer cpu_et, deadline_et, restart_et, rekey_et;

PROCESS(pqcw_main_process, "pqcw main");
PROCESS(pqcw_proto_process, "pqcw protocol");
PROCESS(pqcw_bg_process, "pqcw background traffic");
#if PQCW_DIAG
/* Phase 4.7a diagnosis: PQ-Frag / handshake event trace (diagnosis builds only). */
#define TXE(ev, a, b) printf("PQCW_TXE id=%u seq=%u ev=%s a=%d b=%d st=%u rnd=%u hs=%u\n", \
                             node_id, seq, ev, (int)(a), (int)(b), (unsigned)S->tx.state, \
                             (unsigned)S->tx.round, (unsigned)S->hs.state)
#else
#define TXE(ev, a, b) do { } while(0)
#endif

#if PQCW_DIAG && PQCW_TSCH
/* Phase 4.7a TSCH storm diagnosis: periodic per-node link-layer state. */
PROCESS(pqcw_tsd_process, "pqcw tsch diag");
AUTOSTART_PROCESSES(&pqcw_main_process, &pqcw_proto_process, &pqcw_bg_process,
                    &pqcw_tsd_process);
#else
AUTOSTART_PROCESSES(&pqcw_main_process, &pqcw_proto_process, &pqcw_bg_process);
#endif

/* ------------------------------------------------------------------ */
/* Keys                                                                 */
/* ------------------------------------------------------------------ */
static int is_responder(void) { return node_id == PQCW_RESPONDER_ID; }
static int is_initiator(void) { return role_initiator; }

/* Simulated out-of-band provisioning: any node's public key is derivable. */
static const uint8_t *lookup_peer(uint16_t id, void *arg) {
  sess_t *x = (sess_t *)arg;
  if(id == 0 || id == node_id) {
    return NULL;
  }
  if(x->peer_pk_id != id) {
    if(PQCW_CFG_PROTO == PQCW_PROTO_KEM_AUTH || PQCW_CFG_PROTO == PQCW_PROTO_HYBRID) {
      pqcw_provision_kem((pqcw_level_t)policy.static_level, id, x->peer_pk, tmp_sk);
    } else if(PQCW_CFG_PROTO == PQCW_PROTO_CLASSICAL) {
      pqcw_provision_ed25519(id, x->peer_pk, tmp_sk);
    } else {
      pqcw_provision_sig(id, x->peer_pk, tmp_sk);
    }
    memset(tmp_sk, 0, sizeof(tmp_sk));
    x->peer_pk_id = id;
  }
  return x->peer_pk;
}

static void provision_self(void) {
  if(PQCW_CFG_PROTO == PQCW_PROTO_KEM_AUTH || PQCW_CFG_PROTO == PQCW_PROTO_HYBRID) {
    pqcw_provision_kem((pqcw_level_t)policy.static_level, node_id, own_pk, own_sk);
  } else if(PQCW_CFG_PROTO == PQCW_PROTO_CLASSICAL) {
    pqcw_provision_ed25519(node_id, own_pk, own_sk);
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
  c.lookup_arg = S;
  pqcw_hs_clear(&S->hs);
  pqcw_hs_init(&S->hs, &c);
}

/* ------------------------------------------------------------------ */
/* Reporting                                                            */
/* ------------------------------------------------------------------ */
static void session_begin(void) {
  S->t_start = clock_time();
  S->hs_finished = 0;
  S->rejects = 0;
  S->cyc0 = crypto_cycles;
  S->txb0 = pqcw_tm.app_tx_bytes;
  S->rxb0 = pqcw_tm.app_rx_bytes;
  S->rounds0 = tx_rounds_total;
  S->nack_tx0 = nack_tx;
  S->nack_rx0 = nack_rx;
}

static void report_hs(const char *status) {
  S->t_done = clock_time();
  S->hs_finished = 1;
  printf("PQCW_HS id=%u role=%s cfg=%s mac=%s seq=%u status=%s level=%u lvl0=%u k=%u lat_ms=%lu"
         " sid=%u rejects=%u restarts=%u ignored=%lu errors=%lu rounds=%lu nack_tx=%lu nack_rx=%lu"
         " crypto_cycles=%llu app_tx_bytes=%lu app_rx_bytes=%lu\n",
         node_id, is_initiator() ? "I" : "R", PQCW_CFG_NAME, PQCW_MAC_NAME, seq, status,
         LVL_BITS(S->hs.level), LVL_BITS(S->lvl0), PQCW_CFG_SELECTIVE ? k_span : 0u,
         (unsigned long)((S->t_done - S->t_start) * 1000u / CLOCK_SECOND), S->hs.session_id, S->rejects,
         S->restarts, (unsigned long)ignored_in, (unsigned long)hs_errors,
         (unsigned long)(tx_rounds_total - S->rounds0), (unsigned long)(nack_tx - S->nack_tx0),
         (unsigned long)(nack_rx - S->nack_rx0), (unsigned long long)(crypto_cycles - S->cyc0),
         (unsigned long)(pqcw_tm.app_tx_bytes - S->txb0),
         (unsigned long)(pqcw_tm.app_rx_bytes - S->rxb0));
}

/* ------------------------------------------------------------------ */
/* Network health and guard counters (Phase 4.6)                        */
/* ------------------------------------------------------------------ */
/* RPL_CALLBACK_PARENT_SWITCH / TSCH_CALLBACK_LEAVING_NETWORK (project-conf.h):
   count the events, then run the default TSCH handlers. */
void pqcw_net_parent_switch(rpl_nbr_t *old, rpl_nbr_t *new) {
  net_psw++;
  net_last_switch = clock_time();
#if PQCW_TSCH
  tsch_rpl_callback_parent_switch(old, new);
#else
  (void)old;
  (void)new;
#endif
}

#if PQCW_TSCH
void pqcw_net_tsch_leave(void) {
  net_leave++;
  tsch_rpl_callback_leaving_network();
}
#endif

static void rx_init(sess_t *x) {
  pqf_mode_t m = PQCW_CFG_SELECTIVE ? PQF_MODE_SELECTIVE : PQF_MODE_RAW;
  if(guard_on && PQCW_CFG_SELECTIVE) {
    pqf_rx_init_guarded(&x->rx, m);
  } else {
    pqf_rx_init(&x->rx, m);
  }
}

static void guard_accum_tx(const pqf_tx_t *t) {
  g_fb_auth += t->fb_drop_auth;
  g_fb_replay += t->fb_drop_replay;
  g_fb_merged += t->fb_merged;
  g_fb_clipped += t->fb_clipped;
}

static void guard_accum_rx(const pqf_rx_t *r) {
  g_rx_forged += r->drop_forged;
  g_rx_foreign += r->drop_foreign;
  g_rx_evicted += r->evicted;
  g_rx_conflicts += r->conflicts;
  g_rx_pooled += r->pooled;
}

/* Totals including live transfers. */
static void guard_print(const char *tag) {
  uint32_t a = g_fb_auth, rp = g_fb_replay, m = g_fb_merged, c = g_fb_clipped;
  uint32_t f = g_rx_forged, fo = g_rx_foreign, e = g_rx_evicted, cf = g_rx_conflicts;
  uint32_t pl = g_rx_pooled;
  for(unsigned i = 0; i < PQCW_RESP_SLOTS; i++) {
    a += sess[i].tx.fb_drop_auth;
    rp += sess[i].tx.fb_drop_replay;
    m += sess[i].tx.fb_merged;
    c += sess[i].tx.fb_clipped;
    f += sess[i].rx.drop_forged;
    fo += sess[i].rx.drop_foreign;
    e += sess[i].rx.evicted;
    cf += sess[i].rx.conflicts;
    pl += sess[i].rx.pooled;
  }
  printf("PQCW_GUARD id=%u tag=%s on=%u fb_auth=%lu fb_replay=%lu fb_merged=%lu fb_clipped=%lu"
         " rx_forged=%lu rx_foreign=%lu rx_evicted=%lu rx_conflicts=%lu rx_pooled=%lu\n", node_id,
         tag, guard_on, (unsigned long)a, (unsigned long)rp, (unsigned long)m, (unsigned long)c,
         (unsigned long)f, (unsigned long)fo, (unsigned long)e, (unsigned long)cf,
         (unsigned long)pl);
}

/* Admission-control inputs from RPL-Lite, link-stats, queuebuf and TSCH. */
static void adm_input(pqcw_adm_in_t *in) {
  const struct link_stats *ls = NULL;
  in->has_parent = curr_instance.used && curr_instance.dag.preferred_parent != NULL;
#if PQCW_TSCH
  in->has_parent = in->has_parent && tsch_is_associated;
#endif
  if(in->has_parent) {
    ls = link_stats_from_lladdr(rpl_neighbor_get_lladdr(curr_instance.dag.preferred_parent));
  }
  in->etx_x128 = (ls && ls->etx) ? ls->etx : LINK_STATS_ETX_DIVISOR;
  in->qfree = (uint8_t)queuebuf_numfree();
  in->since_switch_s = (uint32_t)((clock_time() - net_last_switch) / CLOCK_SECOND);
}

/* 0: start now; else seconds to wait (and logs the deferral). */
static uint16_t adm_gate(const char *what) {
  pqcw_adm_in_t in;
  uint16_t d;
  if(!adm_on) {
    return 0;
  }
  adm_input(&in);
  d = pqcw_adm_check(&adm, &adm_cfg, &in, ((uint32_t)random_rand() << 16) | random_rand());
  if(d) {
    printf("PQCW_ADM id=%u what=%s defer_s=%u reasons=%u etx_x128=%u qfree=%u since_sw=%lu\n",
           node_id, what, d, adm.last_reasons, in.etx_x128, in.qfree,
           (unsigned long)in.since_switch_s);
  }
  return d;
}

/* ------------------------------------------------------------------ */
/* Transport                                                            */
/* ------------------------------------------------------------------ */
static uint8_t frames_per_block(void) {
  uint16_t pay;
  if(PQCW_CFG_SELECTIVE) {
    return k_span;
  }
  /* Classical RAW uses stock QUEUEBUF_CONF_NUM = 8 and short messages (<= 134 B),
     so size the frame estimate to the actual message length. PQC RAW baselines
     (a, b) keep the Phase 4.5-4.7a full-datagram formula for reproducibility. */
  pay = (PQCW_CFG_PROTO == PQCW_PROTO_CLASSICAL && S->tx.len < S->tx.block_payload)
        ? S->tx.len : S->tx.block_payload;
  return (uint8_t)(1u + (pay + PQF_HDR_LEN + 8u + 95u) / 96u);
}

static void udp_out(const uint8_t *buf, size_t len) {
  simple_udp_sendto(&udp, buf, (uint16_t)len, &S->peer_addr);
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
  int r;
  etimer_stop(&S->rto_et);
  guard_accum_tx(&S->tx);
  if(guard_on && PQCW_CFG_SELECTIVE) {
    /* Same k frames per block: the guard extension comes out of the payload. */
    r = pqf_tx_start_guarded(&S->tx, PQF_MODE_SELECTIVE, S->hs.session_id, next_msg_id,
                             S->hs_out, (uint16_t)S->hs_out_len,
                             (uint16_t)(bp - PQF_GUARD_EXT), MAX_ROUNDS);
  } else {
    r = pqf_tx_start(&S->tx, PQCW_CFG_SELECTIVE ? PQF_MODE_SELECTIVE : PQF_MODE_RAW,
                     S->hs.session_id, next_msg_id, S->hs_out, (uint16_t)S->hs_out_len, bp,
                     MAX_ROUNDS);
  }
  if(r != 0) {
    printf("PQCW_ERR id=%u tx_start len=%u\n", node_id, (unsigned)S->hs_out_len);
    return;
  }
  TXE("start", next_msg_id, S->hs_out_len);
  next_msg_id = (uint8_t)((next_msg_id % 13u) + 1u); /* 1..13; 14/15 never used */
  process_post(&pqcw_proto_process, EV_TX_EVENT, S);
}

/* Sends the next pending block if the MAC queue has room; else re-arms pacing. */
static void tx_pump(void) {
  size_t n;
  uint8_t need = (uint8_t)(frames_per_block() + 2u);
  if(S->tx.state != PQF_TX_SENDING || !S->have_peer) {
    return;
  }
  if(queuebuf_numfree() < need) {
    etimer_set(&S->pace_et, MS2TICKS(10));
    return;
  }
  n = pqf_tx_next(&S->tx, dgram, sizeof(dgram));
  if(n > 0) {
    uint32_t pace = PACE_MS_PER_FRAME * frames_per_block() + 1u;
#if PQCW_TSCH && defined(PQCW_EPH) && PQCW_EPH
    {
      /* Phase 4.7b tempo rule: T_pace between block starts once the first
         hop is confirmed for ephemeral cells (0 otherwise). */
      extern uint32_t pqcw_eph_pace_ms(uint16_t sid, uint8_t msg, uint8_t k);
      uint32_t ep = pqcw_eph_pace_ms(S->tx.session_id, S->tx.msg_id, frames_per_block());
      if(ep > pace) {
        pace = ep;
      }
    }
#endif
    udp_out(dgram, n);
    etimer_set(&S->pace_et, MS2TICKS(pace));
  } else {
    etimer_set(&S->rto_et, MS2TICKS(pqf_tx_timeout_ms(&S->tx, RTO_BASE_MS,
                                                  FRAME_MS * frames_per_block())));
  }
}

/* Session slot of a peer. The initiator and a single-slot responder always
   use slot 0; a multi-slot responder allocates a free slot for a new peer
   on its first data block and returns NULL when every slot is busy. */
static sess_t *slot_for(const uip_ipaddr_t *addr, int may_alloc) {
  sess_t *f = NULL;
  if(PQCW_RESP_SLOTS == 1 || is_initiator()) {
    return &sess[0];
  }
  for(unsigned i = 0; i < PQCW_RESP_SLOTS; i++) {
    if(sess[i].used && uip_ipaddr_cmp(&sess[i].peer_addr, addr)) {
      return &sess[i];
    }
    if(!sess[i].used && f == NULL) {
      f = &sess[i];
    }
  }
  if(f == NULL || !may_alloc) {
    return NULL;
  }
  f->used = 1;
  uip_ipaddr_copy(&f->peer_addr, addr);
  f->have_peer = 1;
  f->done_at = 0;
  f->hs_finished = 0;
  guard_accum_rx(&f->rx);
  guard_accum_tx(&f->tx);
  rx_init(f);
  memset(&f->tx, 0, sizeof(f->tx));
  S = f;
  hs_setup();
  return f;
}

/* Responder: frees slots whose session ended LINGER ago (late duplicates are
   still re-acknowledged meanwhile) or that stayed idle for SLOT_IDLE. */
static void slot_sweep(void) {
  clock_time_t now = clock_time();
  if(PQCW_RESP_SLOTS == 1 || is_initiator()) {
    return;
  }
  for(unsigned i = 0; i < PQCW_RESP_SLOTS; i++) {
    sess_t *x = &sess[i];
    if(!x->used || cpu_owner == x || x->msg_pending) {
      continue;
    }
    if((x->done_at && now - x->done_at > (clock_time_t)SLOT_LINGER_S * CLOCK_SECOND) ||
       (!x->done_at && now - x->last_active > (clock_time_t)SLOT_IDLE_S * CLOCK_SECOND)) {
      etimer_stop(&x->pace_et);
      etimer_stop(&x->rto_et);
      ctimer_stop(&x->gap_ct);
      x->used = 0;
      x->have_peer = 0;
    }
  }
}

static void gap_timeout(void *p) {
  size_t fl;
  S = (sess_t *)p;
  if(pqf_rx_on_gap_timeout(&S->rx, fbuf, sizeof(fbuf), &fl) == PQF_EV_FEEDBACK && fl) {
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
  if((S = slot_for(sender_addr, type == PQF_T_DATA)) == NULL) {
    slot_full_drops++;
    return;
  }
  S->last_active = clock_time();
  if(!S->have_peer) {
    uip_ipaddr_copy(&S->peer_addr, sender_addr);
    S->have_peer = 1;
  }
  if(type == PQF_T_DATA) {
    ev = pqf_rx_on_block(&S->rx, data, datalen, fbuf, sizeof(fbuf), &fl);
    if(fl > 0) {
      /* Feedback goes to the block's sender (normally the peer). */
      if((fbuf[0] >> 4) == PQF_T_NACK) {
        nack_tx++;
      }
      simple_udp_sendto(&udp, fbuf, (uint16_t)fl, sender_addr);
      pqcw_tm.app_tx_dgrams++;
      pqcw_tm.app_tx_bytes += (uint32_t)fl;
    }
    if(PQCW_CFG_SELECTIVE && S->rx.state == PQF_RX_RECEIVING) {
      ctimer_set(&S->gap_ct, MS2TICKS(GAP_MS), gap_timeout, S);
    }
    if(ev == PQF_EV_COMPLETE) {
      ctimer_stop(&S->gap_ct);
      process_post(&pqcw_proto_process, EV_MSG, S);
    }
  } else {
    if(type == PQF_T_NACK) {
      nack_rx++;
    }
    ev = pqf_tx_on_feedback(&S->tx, data, datalen);
    TXE("fb", type, ev);
    /* PQCW_FIX_FAILED: a NACK that exhausts the round limit returns
       PQF_EV_FAILED; Phases 4-4.6 ignored it (the transfer then hung until the
       handshake deadline). It is now handled like an RTO failure. */
    if(ev == PQF_EV_DONE || ev == PQF_EV_RESEND || (PQCW_FIX_FAILED && ev == PQF_EV_FAILED)) {
      process_post(&pqcw_proto_process, EV_TX_EVENT, S);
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
  S->post_action = action;
  cpu_owner = S;
  cpu_busy = 1;
  if(us == 0) {
    process_post(&pqcw_proto_process, PROCESS_EVENT_CONTINUE, &cpu_et);
    return;
  }
  ENERGEST_ON(ENERGEST_TYPE_CRYPTO);
  etimer_set(&cpu_et, (clock_time_t)((us * CLOCK_SECOND + 999999u) / 1000000u));
}

static void stop_transport(void) {
  etimer_stop(&S->rto_et);
  etimer_stop(&S->pace_et);
}

static void finish_session(const char *status) {
  if(S->hs_finished) {
    return;
  }
  report_hs(status);
  if(guard_on) {
    guard_print("hs");
  }
  if(!is_initiator()) {
    S->done_at = clock_time() + 1;
    return;
  }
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
      S->rejects++;
      if(PQCW_CFG_ADAPTIVE) {
        pqcw_ctrl_on_reject(&ctrl, S->hs_level, S->hs.level);
      }
      S->hs_level = S->hs.level;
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
    printf("PQCW_ERR id=%u hs_result=%d state=%d sid=%u\n", node_id, r, (int)S->hs.state,
           S->hs.session_id);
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
  S->hs_level = out.level;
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
      S->hs_level = PQCW_CFG_LEVEL;
    }
    S->lvl0 = S->hs_level;
    S->restarts = 0;
    session_begin();
    etimer_set(&deadline_et, (clock_time_t)HS_DEADLINE_S * CLOCK_SECOND);
    printf("PQCW_START id=%u seq=%u level=%u k=%u\n", node_id, seq, LVL_BITS(S->hs_level),
           PQCW_CFG_SELECTIVE ? k_span : 0u);
  }
  stop_transport();
  hs_setup();
  PQCLEAN_randombytes(sidb, 2);
  r = pqcw_hs_start(&S->hs, (pqcw_level_t)S->hs_level, pqcw_get16(sidb), S->hs_out, sizeof(S->hs_out),
                    &S->hs_out_len);
  handle_result(r);
  return r;
}

static int is_init_msg(uint8_t type) {
  return type == PQCW_T_KA_INIT || type == PQCW_T_SIG_INIT ||
         type == PQCW_T_CLS_INIT || type == PQCW_T_HYB_INIT;
}

static void process_message(void) {
  const uint8_t *m = pqf_rx_msg(&S->rx, &msg_in_len);
  pqcw_hdr_t h;
  int r;
  if(m == NULL) {
    return;
  }
  memcpy(msg_in, m, msg_in_len);
  pqf_rx_release(&S->rx);
  if(pqcw_hdr_read(msg_in, msg_in_len, &h) != 0) {
    return;
  }
  if(PQCW_RESP_SLOTS > 1 && is_responder() && S->hs.state == PQCW_ST_IDLE &&
     !is_init_msg(h.type)) {
    /* Late duplicate of a finished session whose slot was already released:
       nothing to resume, release the new slot again. */
    ignored_in++;
    S->done_at = clock_time() + 1;
    return;
  }
  if(is_responder() && is_init_msg(h.type)) {
    if(!pqcw_rl_allow(&rl, pqcw_get16(msg_in + PQCW_HDR_LEN), (uint32_t)clock_seconds())) {
      printf("PQCW_RL id=%u dropped INIT\n", node_id);
      return;
    }
    if(S->hs.state != PQCW_ST_IDLE || h.session_id != S->hs.session_id) {
      hs_setup();
      S->lvl0 = h.level;
      session_begin();
    }
    S->hs_level = h.level;
  }
  r = pqcw_hs_input(&S->hs, msg_in, msg_in_len, S->hs_out, sizeof(S->hs_out), &S->hs_out_len);
  TXE("hsin", msg_in_len, r);
  /* A message accepted by the handshake implicitly acknowledges the last
     message sent; ignored or invalid input (e.g. a forged reject) does not. */
  if(r != PQCW_HS_IGNORED && r >= 0 && (S->tx.state == PQF_TX_SENDING || S->tx.state == PQF_TX_WAIT_FB)) {
    pqf_tx_finish(&S->tx);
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
/* Session an event of the protocol process belongs to (NULL: stale). */
static sess_t *session_of_event(process_event_t ev, void *data) {
  if(ev == EV_MSG || ev == EV_TX_EVENT) {
    return (sess_t *)data;
  }
  if(data == &cpu_et) {
    return cpu_owner ? cpu_owner : &sess[0];
  }
  if(ev == PROCESS_EVENT_TIMER) {
    for(unsigned i = 0; i < PQCW_RESP_SLOTS; i++) {
      if(data == &sess[i].pace_et || data == &sess[i].rto_et) {
        return &sess[i];
      }
    }
  }
  return &sess[0];
}

PROCESS_THREAD(pqcw_proto_process, ev, data)
{
  int r;
  PROCESS_BEGIN();
#if PQCW_TSCH && defined(PQCW_EPH) && PQCW_EPH
  {
    extern void pqcw_eph_init(void);
    pqcw_eph_init();
  }
#endif

  while(1) {
    PROCESS_WAIT_EVENT();
    S = session_of_event(ev, data);
    if(S == NULL) {
      continue;
    }

    if(ev == EV_START && is_initiator()) {
      seq = 0;
      start_session(1);

    } else if(ev == PROCESS_EVENT_TIMER && data == &rekey_et) {
      seq++;
      start_session(1);

    } else if(ev == EV_MSG) {
      if(cpu_busy) {
        S->msg_pending = 1;
      } else {
        process_message();
      }

    } else if((ev == PROCESS_EVENT_TIMER || ev == PROCESS_EVENT_CONTINUE) && data == &cpu_et) {
      ENERGEST_OFF(ENERGEST_TYPE_CRYPTO);
      cpu_busy = 0;
      if(S->post_action == PA_SEND) {
        tx_start();
      } else if(S->post_action == PA_REPORT) {
        finish_session("OK");
      }
      S->post_action = PA_NONE;
      cpu_owner = NULL;
      /* Messages that completed while the CPU was busy, own session first. */
      for(unsigned i = 0; i <= PQCW_RESP_SLOTS && !cpu_busy; i++) {
        sess_t *x = i == 0 ? S : &sess[i - 1];
        if(x->used && x->msg_pending) {
          x->msg_pending = 0;
          S = x;
          process_message();
        }
      }

    } else if(ev == PROCESS_EVENT_TIMER && data == &S->pace_et) {
      tx_pump();

    } else if(ev == PROCESS_EVENT_TIMER && data == &S->rto_et) {
      r = pqf_tx_on_timeout(&S->tx);
      TXE("rto", r, 0);
      if(r == PQF_EV_RESEND) {
        tx_rounds_total++;
        tx_pump();
      } else if(r == PQF_EV_FAILED && is_initiator() && !S->hs_finished) {
        TXE("txfail", retry_tx, S->restarts);
        if(retry_tx && S->restarts < restarts_max) {
          /* Experiment F: M1 or M3 undeliverable (e.g. responder slots
             busy): restart after a random back-off within RESTART_S. */
          etimer_set(&restart_et, CLOCK_SECOND + random_rand() %
                     ((clock_time_t)RESTART_S * CLOCK_SECOND));
        } else {
          finish_session("FAIL_TX");
        }
      }

    } else if(ev == EV_TX_EVENT) {
      if(S->tx.state == PQF_TX_SENDING) {
        etimer_stop(&S->rto_et);
        if(S->tx.round > 0 && S->tx.round_blocks == 0) {
          tx_rounds_total++;
        }
        tx_pump();
#if PQCW_FIX_FAILED
      } else if(S->tx.state == PQF_TX_FAILED) {
        stop_transport();
        if(is_initiator() && !S->hs_finished) {
          TXE("txfail_fb", retry_tx, S->restarts);
          if(retry_tx && S->restarts < restarts_max) {
            etimer_set(&restart_et, CLOCK_SECOND + random_rand() %
                       ((clock_time_t)RESTART_S * CLOCK_SECOND));
          } else {
            finish_session("FAIL_TX");
          }
        }
#endif
      } else if(S->tx.state == PQF_TX_DONE) {
        TXE("txdone", 0, 0);
        stop_transport();
        if(is_initiator() && pqcw_hs_established(&S->hs)) {
          finish_session("OK");
        } else if(is_initiator() && S->restarts < restarts_max && !S->hs_finished) {
          /* M1 delivered: wait for M2, restart the handshake if it never comes. */
          etimer_set(&restart_et, (clock_time_t)RESTART_S * CLOCK_SECOND);
        }
      }

    } else if(ev == PROCESS_EVENT_TIMER && data == &restart_et) {
      if(is_initiator() && !S->hs_finished && !pqcw_hs_established(&S->hs)) {
        uint16_t d = adm_gate("restart");
        if(d) {
          etimer_set(&restart_et, (clock_time_t)d * CLOCK_SECOND);
          continue;
        }
        S->restarts++;
        printf("PQCW_RESTART id=%u seq=%u n=%u\n", node_id, seq, S->restarts);
        start_session(0);
      }

    } else if(ev == PROCESS_EVENT_TIMER && data == &deadline_et) {
      if(is_initiator() && !S->hs_finished) {
        finish_session("FAIL_DEADLINE");
      }
    }
  }
  PROCESS_END();
}

/* Storm start offset: uniform in [0, go_window_ms) from the node's PRNG
   (seeded by the Cooja simulation seed). */
static clock_time_t go_delay(void) {
  uint32_t r = ((uint32_t)random_rand() << 16) | random_rand();
  return MS2TICKS(go_window_ms ? r % go_window_ms : 0) + 1;
}

static void serial_command(const char *line) {
  char *end;
  if(strncmp(line, "tm ", 3) == 0) {
    pqcw_tm_print(line + 3, crypto_cycles);
    printf("PQCW_NET id=%u tag=%s psw=%lu tsch_leave=%lu adm_on=%u adm_defer=%lu adm_forced=%lu"
           " adm_defer_s=%lu\n", node_id, line + 3, (unsigned long)net_psw,
           (unsigned long)net_leave, adm_on, (unsigned long)adm.deferrals,
           (unsigned long)adm.forced, (unsigned long)adm.deferred_total_s);
#if PQCW_FIX47 && PQCW_TSCH
    {
      extern uint32_t pqcw_orch_fallback_packets;
      printf("PQCW_ORC id=%u tag=%s fallback=%lu\n", node_id, line + 3,
             (unsigned long)pqcw_orch_fallback_packets);
    }
#endif
#if PQCW_BURST_PROBE
    {
      struct pqcw_burst_probe {
        uint32_t slots, overlap, overlap_sf[3];
      };
      extern struct pqcw_burst_probe pqcw_burst_tx, pqcw_burst_rx;
      const struct pqcw_burst_probe *b[2] = { &pqcw_burst_tx, &pqcw_burst_rx };
      for(int i = 0; i < 2; i++) {
        printf("PQCW_BST id=%u tag=%s side=%s slots=%lu overlap=%lu eb=%lu uc=%lu common=%lu\n",
               node_id, line + 3, i ? "rx" : "tx", (unsigned long)b[i]->slots,
               (unsigned long)b[i]->overlap, (unsigned long)b[i]->overlap_sf[0],
               (unsigned long)b[i]->overlap_sf[1], (unsigned long)b[i]->overlap_sf[2]);
      }
    }
#endif
#if PQCW_TSCH && defined(PQCW_QPROBE) && PQCW_QPROBE
    {
      extern void pqcw_qprobe_print(const char *tag);
      pqcw_qprobe_print(line + 3);
    }
#endif
#if PQCW_TSCH && defined(PQCW_EPH) && PQCW_EPH
    {
      extern void pqcw_eph_print(const char *tag);
      pqcw_eph_print(line + 3);
    }
#endif
    if(guard_on) {
      guard_print(line + 3);
    }
    if(pqcw_atk_stats.data_seen) {
      printf("PQCW_ATKS id=%u tag=%s data_seen=%lu nack_forged=%lu data_forged=%lu"
             " forged_bytes=%lu forge_dropped=%lu\n", node_id, line + 3,
             (unsigned long)pqcw_atk_stats.data_seen, (unsigned long)pqcw_atk_stats.nack_forged,
             (unsigned long)pqcw_atk_stats.data_forged,
             (unsigned long)pqcw_atk_stats.forged_bytes,
             (unsigned long)pqcw_atk_stats.forge_dropped);
    }
    if(is_responder() && PQCW_RESP_SLOTS > 1) {
      printf("PQCW_RESP id=%u tag=%s slot_full=%lu rl_drop=%lu\n", node_id, line + 3,
             (unsigned long)slot_full_drops, (unsigned long)rl.dropped);
    }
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
  } else if(strncmp(line, "guard ", 6) == 0) {
    /* Both endpoints must agree; issued before the first handshake. */
    guard_on = (uint8_t)(strtoul(line + 6, NULL, 10) != 0);
    for(unsigned i = 0; i < PQCW_RESP_SLOTS; i++) {
      rx_init(&sess[i]);
    }
  } else if(strncmp(line, "adm ", 4) == 0) {
    adm_on = (uint8_t)(strtoul(line + 4, NULL, 10) != 0);
  } else if(strcmp(line, "hold") == 0) {
    hold_go = 1;
  } else if(strncmp(line, "go ", 3) == 0) {
    go_window_ms = (uint32_t)strtoul(line + 3, NULL, 10) * 1000u;
    if(go_window_ms == 0) {
      go_window_ms = 1;
    }
    process_post(&pqcw_main_process, PQCW_EV_GO, NULL);
  } else if(strcmp(line, "rtx") == 0) {
    retry_tx = 1;
  } else if(strncmp(line, "rl ", 3) == 0) {
    pqcw_rl_init(&rl, 60, policy.rate_max, (uint8_t)strtoul(line + 3, NULL, 10));
  } else if(strncmp(line, "bg ", 3) == 0) {
    bg_period_s = (uint16_t)strtoul(line + 3, NULL, 10);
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
  PQCW_EV_GO = process_alloc_event();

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
  for(unsigned i = 0; i < PQCW_RESP_SLOTS; i++) {
    rx_init(&sess[i]);
  }
  pqcw_adm_cfg_default(&adm_cfg, PQCW_TSCH);
  pqcw_adm_init(&adm);
  /* Slot 0 is permanently assigned unless this node is a multi-slot responder. */
  sess[0].used = PQCW_RESP_SLOTS == 1 || !is_responder();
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
        if(NETSTACK_ROUTING.node_is_reachable() &&
           NETSTACK_ROUTING.get_root_ipaddr(&sess[0].peer_addr)) {
          ready = 1;
          sess[0].have_peer = 1;
          printf("PQCW_READY id=%u stab_s=%lu rank=%u\n", node_id, (unsigned long)stab_s,
                 (unsigned)curr_instance.dag.rank);
          etimer_set(&et, (clock_time_t)stab_s * CLOCK_SECOND + 1);
          continue;
        }
        etimer_set(&et, CLOCK_SECOND);
      } else if(role_initiator && ready == 1 && hold_go) {
        ready = 3; /* stabilised; the handshake waits for "go" */
        if(go_window_ms) {
          etimer_set(&go_et, go_delay());
        }
      } else if(role_initiator && ready == 1) {
        ready = 2;
        process_post(&pqcw_proto_process, EV_START, NULL);
      } else if(!role_initiator) {
        slot_sweep();
        etimer_set(&et, CLOCK_SECOND);
      }
    } else if(ev == PROCESS_EVENT_TIMER && data == &go_et && ready == 3) {
      uint16_t d = adm_gate("start");
      if(d) {
        etimer_set(&go_et, (clock_time_t)d * CLOCK_SECOND);
        continue;
      }
      ready = 2;
      process_post(&pqcw_proto_process, EV_START, NULL);
    } else if(ev == PQCW_EV_GO && ready == 3) {
      etimer_set(&go_et, go_delay());
    }
  }
  PROCESS_END();
}

/* ------------------------------------------------------------------ */
/* Background sensing traffic (Experiment F)                            */
/* ------------------------------------------------------------------ */
/* Every non-root node sends one BG_LEN-byte UDP reading to the root every
   bg_period_s seconds (first one at a random offset within the period),
   from the moment the root becomes reachable. Sender and root log every
   packet (PQCW_DTX / PQCW_DRX), so the analysis computes the packet delivery
   ratio for any time window (before, during and after a re-keying storm). */
#define PQCW_BG_PORT 61618
#define BG_LEN 32u
static struct simple_udp_connection bg_udp;

static void bg_rx(struct simple_udp_connection *c, const uip_ipaddr_t *sender_addr,
                  uint16_t sender_port, const uip_ipaddr_t *receiver_addr,
                  uint16_t receiver_port, const uint8_t *data, uint16_t datalen) {
  (void)c; (void)sender_addr; (void)sender_port; (void)receiver_addr; (void)receiver_port;
  if(datalen == BG_LEN) {
    printf("PQCW_DRX src=%u seq=%lu\n", (unsigned)pqcw_get16(data),
           (unsigned long)(((uint32_t)pqcw_get16(data + 2) << 16) | pqcw_get16(data + 4)));
  }
}

PROCESS_THREAD(pqcw_bg_process, ev, data)
{
  static struct etimer bg_et;
  static uint32_t bg_seq;
  static uip_ipaddr_t root;
  static uint8_t pkt[BG_LEN];
  PROCESS_BEGIN();
  simple_udp_register(&bg_udp, PQCW_BG_PORT, NULL, PQCW_BG_PORT, bg_rx);
  if(is_responder()) {
    PROCESS_EXIT();
  }
  /* Wait for the scenario command and for a route to the root. */
  do {
    etimer_set(&bg_et, CLOCK_SECOND);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&bg_et));
  } while(bg_period_s == 0 || !NETSTACK_ROUTING.node_is_reachable() ||
          !NETSTACK_ROUTING.get_root_ipaddr(&root));
  etimer_set(&bg_et, 1 + random_rand() % ((clock_time_t)bg_period_s * CLOCK_SECOND));
  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&bg_et));
    etimer_reset(&bg_et);
    if(bg_seq == 0) {
      etimer_set(&bg_et, (clock_time_t)bg_period_s * CLOCK_SECOND);
    }
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = (uint8_t)(node_id >> 8);
    pkt[1] = (uint8_t)node_id;
    pkt[2] = (uint8_t)(bg_seq >> 24);
    pkt[3] = (uint8_t)(bg_seq >> 16);
    pkt[4] = (uint8_t)(bg_seq >> 8);
    pkt[5] = (uint8_t)bg_seq;
    NETSTACK_ROUTING.get_root_ipaddr(&root);
    simple_udp_sendto(&bg_udp, pkt, BG_LEN, &root);
    printf("PQCW_DTX id=%u seq=%lu\n", node_id, (unsigned long)bg_seq);
    bg_seq++;
  }
  PROCESS_END();
}

#if PQCW_DIAG && PQCW_TSCH
/* Every 10 s: TSCH association, time source and its queue, RPL preferred
   parent and rank, free queue buffers, global TSCH queue, seconds since the
   last time-source synchronisation and the TSCH tx/rx/sync counters. Node ids
   are the last byte of the link-layer address (0 = none). */
static unsigned lladdr_id(const linkaddr_t *a) {
  return a != NULL ? a->u8[LINKADDR_SIZE - 1] : 0;
}

/* Tx link in the Orchestra unicast slotframe (handle 1) at the receiver-based
   timeslot of node id n (ORCHESTRA_LINKADDR_HASH = last address byte). */
static int uc_tx_link(unsigned n) {
  struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(1);
  struct tsch_link *l = sf != NULL ? tsch_schedule_get_link_by_offsets(sf,
                                       (uint16_t)(n % ORCHESTRA_UNICAST_PERIOD), 0) : NULL;
  return l != NULL && (l->link_options & LINK_OPTION_TX) ? 1 : 0;
}

void pqcw_diag_nbr_updated(const linkaddr_t *a, uint8_t is_added) {
  unsigned n = lladdr_id(a);
  printf("PQCW_NBU id=%u nbr=%u added=%u slot=%u\n", node_id, n, is_added,
         n % ORCHESTRA_UNICAST_PERIOD);
  orchestra_callback_neighbor_updated(a, is_added);
}

PROCESS_THREAD(pqcw_tsd_process, ev, data)
{
  static struct etimer tsd_et;
  struct tsch_neighbor *ts;
  rpl_nbr_t *par;
  PROCESS_BEGIN();
  etimer_set(&tsd_et, 10 * CLOCK_SECOND);
  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&tsd_et));
    etimer_reset(&tsd_et);
    ts = tsch_queue_get_time_source();
    par = curr_instance.used ? curr_instance.dag.preferred_parent : NULL;
    printf("PQCW_TSD id=%u assoc=%d ts=%u tsq=%d par=%u rank=%u qfree=%d gq=%d ebq=%d"
           " sync_age=%lu tx=%lu rx=%lu sync=%lu leave=%lu psw=%lu\n",
           node_id, tsch_is_associated, ts != NULL ? lladdr_id(tsch_queue_get_nbr_address(ts)) : 0,
           ts != NULL ? tsch_queue_nbr_packet_count(ts) : -1,
           par != NULL ? lladdr_id(rpl_neighbor_get_lladdr(par)) : 0,
           curr_instance.used ? (unsigned)curr_instance.dag.rank : 0xffffu,
           (int)queuebuf_numfree(), tsch_queue_global_packet_count(),
           n_eb != NULL ? tsch_queue_nbr_packet_count(n_eb) : -1,
           tsch_is_coordinator ? 0ul
             : (unsigned long)((clock_time() - tsch_last_sync_time) / CLOCK_SECOND),
           tx_count, rx_count, sync_count, (unsigned long)net_leave, (unsigned long)net_psw);
    /* Per-neighbour TSCH queues that hold packets (Cooja link-layer addresses
       are 00:0n repeated, n = node id). */
    for(unsigned i = 1; i <= 32; i++) {
      linkaddr_t a;
      struct tsch_neighbor *nb;
      int cnt;
      for(unsigned j = 0; j < LINKADDR_SIZE; j += 2) {
        a.u8[j] = (uint8_t)(i >> 8);
        a.u8[j + 1] = (uint8_t)i;
      }
      nb = tsch_queue_get_nbr(&a);
      if(nb != NULL && (cnt = tsch_queue_nbr_packet_count(nb)) > 0) {
        printf("PQCW_TSQ id=%u nbr=%u n=%d txl=%u ded=%u bw=%u be=%u ts=%u slot=%u uc_tx=%d\n",
               node_id, i, cnt, nb->tx_links_count, nb->dedicated_tx_links_count,
               nb->backoff_window, nb->backoff_exponent, nb->is_time_source,
               i % ORCHESTRA_UNICAST_PERIOD, uc_tx_link(i));
      }
    }
  }
  PROCESS_END();
}
#endif
