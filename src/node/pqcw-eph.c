/*
 * Fragmentation-aware ephemeral TSCH cells on Orchestra (Phase 4.7b, Stage 1):
 * Contiki-NG glue of src/transport/ephcell.c. Design: docs/ARCHITECTURE.md,
 * Section 2.6. Built with PQCW_EPH=1 (TSCH, Orchestra with the PR #3355 rule,
 * PQCW_QPROBE=1). third_party/ is not modified:
 *
 * - TSCH_CALLBACK_PACKET_READY is pqcw_eph_packet_ready() (project-conf.h):
 *   Orchestra binds every frame first; frames of eligible PQ-Frag DATA
 *   datagrams (UDP 61617, block_cnt >= EPH_B_MIN, read from the datagram in
 *   uip_buf, which sicslowpan output fragments) to a confirmed next hop are
 *   then re-bound to the ephemeral slotframe (handle 3, any timeslot, the
 *   link's channel offset). At the source the block count comes from the
 *   PQ-Frag metadata interface (pqf_set_meta_hook).
 * - tcpip_input() is wrapped (-Wl,--wrap): received eligible DATA datagrams
 *   install the receiver's Rx set, ACKs end transfers.
 * - tsch_queue_get_unicast_packet_for_any() is wrapped: ephemeral Tx links
 *   use the broadcast address (like Orchestra's receiver-based Tx cells) and
 *   serve only the queue of the neighbour they were installed for.
 * - tsch_schedule_get_next_active_link() is wrapped: EB guard (an ephemeral
 *   Tx cell yields to the time source's EB Rx cell), coincidence counters,
 *   own unicast Rx cells taken, and the window of c-hat per next hop.
 * - The TSCH queue wrappers of pqcw-queue-probe.c report enqueued, sent and
 *   freed frames (pqcw_eph_on_add / _on_sent / _on_free) for hop
 *   confirmation, the ephemeral-bound queue count and the use counters.
 * - Section 2.6.7: every candidate Tx offset of R_X gets a link; in each
 *   ephemeral slotframe only min(4, candidates) of them are used, chosen by
 *   eph_tx_active() from (self, next hop, ASN / EPH_L); records end early
 *   on the last block or after K x the measured inter-datagram interval;
 *   per-record end lines (PQCW_EPR), table-full refusals (PQCW_EPF) and Tx
 *   opportunity counters for the storm diagnosis.
 * - Section 2.6.8: NOACKs in ephemeral cells are not counted in link-stats
 *   (pqcw_eph_ls_filter(), called by the link-stats wrapper of
 *   pqcw-telemetry.c); 2 consecutive ephemeral NOACKs to a next hop end its
 *   TX records (EPH_REL_NOACK) and re-bind its queued ephemeral-bound frames
 *   to their Orchestra cells; hop confirmation counts only the frames of the
 *   record itself (record generation in the frame tag); PQCW_EPH_NBR_EXCL=1
 *   also excludes the Orchestra unicast Rx offsets of all IPv6 neighbours.
 * - A 250 ms ctimer runs eph_tick() (timeouts, draining), detects parent
 *   switches, neighbour removal and TSCH leave, and keeps the installed cells
 *   equal to the cells implied by the live records (plus the Tx cells of a
 *   neighbour that still has ephemeral-bound frames queued, counted as
 *   orphan cells).
 */
#include "contiki.h"
#include "sys/ctimer.h"
#include "sys/node-id.h"
#include "lib/list.h"
#include "net/packetbuf.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uipbuf.h"
#include "net/ipv6/uip-ds6-nbr.h"
#include "net/link-stats.h"
#include "net/mac/mac.h"
#include "net/mac/framer/frame802154.h"
#include "net/mac/tsch/tsch.h"
#include "net/mac/tsch/tsch-queue.h"
#include "net/mac/tsch/tsch-schedule.h"
#include "net/mac/tsch/tsch-slot-operation.h"
#include "net/queuebuf.h"
#include "orchestra.h"
#include "net/routing/rpl-lite/rpl.h"
#include "transport/ephcell.h"
#include "transport/pqfrag.h"
#include <stdio.h>
#include <string.h>

#ifndef PQCW_EPH_EB_GUARD
#define PQCW_EPH_EB_GUARD 1
#endif
#ifndef PQCW_EPH_NBR_EXCL
#define PQCW_EPH_NBR_EXCL 0
#endif
#define EPH_NOACK_STOP 2u /* consecutive ephemeral NOACKs that end a hop */
#define EPH_HANDLE 3u
#define EPH_PORT 61617u
#define EPH_TAGS 48u     /* > TSCH packet pool of the builds */
#define EPH_NBR 12u      /* next hops / senders remembered */
#define EPH_CW 8u        /* c-hat window: ephemeral slotframes */
#define CELL_RX 0xfffeu

#if ORCHESTRA_UNICAST_PERIOD != 17
#error "ephemeral slotframe length EPH_L must equal ORCHESTRA_UNICAST_PERIOD"
#endif

int orchestra_callback_packet_ready(void);
void __real_tcpip_input(void);
struct tsch_link *__real_tsch_schedule_get_next_active_link(struct tsch_asn_t *asn,
                                                            uint16_t *time_offset,
                                                            struct tsch_link **backup_link);

static eph_table_t tab;
static uint16_t self_id;
static uint16_t inst[EPH_L];  /* installed cell: next hop, CELL_RX or EPH_NONE */
static uint8_t inst_choff[EPH_L];
static uint8_t n_inst;
static struct ctimer tick_ct;
static uint8_t started;
static uint16_t last_parent = EPH_NONE;
static uint8_t was_assoc;

struct nbr_ent {
  uint16_t id;
  linkaddr_t addr;
  eph_mask_t last_mask;        /* Tx cells last used towards this neighbour */
  uint32_t cw_sfn[EPH_CW];
  uint8_t cw_sch[EPH_CW], cw_lost[EPH_CW];
  uint32_t cw_conf;            /* t_conf the window belongs to */
  uint8_t noack_run;           /* consecutive NOACKs in ephemeral cells */
  uint8_t noack_stop;          /* hop ended by NOACKs, pending at the next tick */
};
static struct nbr_ent nbr[EPH_NBR];

/* Orchestra's binding of a frame, kept to re-bind it (Section 2.6.8). */
struct orch_bind {
  uint16_t sf, ts, co;
};
static struct {
  const struct tsch_packet *p;
  eph_key_t key;
  uint16_t next;
  uint8_t in_eph;
  uint16_t gen;
  struct orch_bind ob;
} tag[EPH_TAGS];
static struct {
  uint8_t valid;
  eph_key_t key;
  uint16_t next;
  uint8_t in_eph;
  uint16_t gen;
  struct orch_bind ob;
} pend;

/* Own transfer reported by the PQ-Frag metadata interface. */
static struct {
  uint8_t valid;
  uint16_t sid;
  uint8_t msg, block_cnt;
} own;

struct pqcw_eph_cnt {
  uint32_t bound, orch;             /* eligible frames: ephemeral / Orchestra */
  uint32_t tx_occ, rx_occ;          /* ephemeral cells selected by TSCH */
  uint32_t att, att_ok, att_noack;  /* transmission attempts in ephemeral cells */
  uint32_t lost[3][2];              /* ephemeral cell [Tx/Rx] lost to handle 0..2 */
  uint32_t won[3][2];               /* ephemeral cell won over a link of handle 0..2 */
  uint32_t guard_skips;
  uint32_t ucrx_lost[4];            /* own unicast Rx cell lost to handle 0..3 */
  uint32_t add_fail, rm_fail;       /* schedule updates refused (TSCH locked) */
  uint32_t orphan_cells, orphan_flush;
  uint32_t rx_conflict;             /* Rx offsets dropped for a Tx cell */
  uint32_t meta_start, meta_done, meta_failed, meta_rx;
  uint32_t pace_n, pace_sum_ms, pace_max_ms;
  uint32_t path_parent, path_nbr, leaves;
  /* Section 2.6.7: Tx opportunities = used (rotation-active) ephemeral Tx
     cells as scheduled; _f: with an ephemeral-bound frame queued to its next
     hop. lost_f[h]: of those, executed as a link of handle h instead. */
  uint32_t opp, opp_f, lost_f[3], guard_f, rot_idle;
  /* Section 2.6.8 */
  uint32_t ls_eph_ok, ls_eph_skip, ls_eph_noack_tx; /* link-stats filter */
  uint32_t noack_stops, rebind, rebind_wait;
  uint32_t nbr_excl_cells;                          /* offsets excluded as neighbours' Rx */
} pqcw_eph_cnt;

/* ASN of the timeslot being scheduled (link selection wrapper), else the
   current one: the rotation of a Tx cell depends on the slotframe number. */
static uint8_t eval_set;
static struct tsch_asn_t eval_asn;

/* ------------------------------------------------------------------ */
static uint32_t now_ms(void) {
  return (uint32_t)((uint64_t)clock_time() * 1000u / CLOCK_SECOND);
}

static uint8_t choff_of(const linkaddr_t *a) {
  return (uint8_t)(ORCHESTRA_LINKADDR_HASH(a) %
                   (ORCHESTRA_UNICAST_MAX_CHANNEL_OFFSET - ORCHESTRA_UNICAST_MIN_CHANNEL_OFFSET + 1)
                   + ORCHESTRA_UNICAST_MIN_CHANNEL_OFFSET);
}

static struct nbr_ent *nbr_get(uint16_t id, const linkaddr_t *a) {
  struct nbr_ent *f = NULL;
  for(unsigned i = 0; i < EPH_NBR; i++) {
    if(nbr[i].id == id) {
      return &nbr[i];
    }
    if(f == NULL && nbr[i].id == 0) {
      f = &nbr[i];
    }
  }
  if(f != NULL && a != NULL) {
    memset(f, 0, sizeof(*f));
    f->id = id;
    linkaddr_copy(&f->addr, a);
  }
  return a != NULL ? f : NULL;
}

static unsigned queued_eph(uint16_t next) {
  unsigned n = 0;
  for(unsigned i = 0; i < EPH_TAGS; i++) {
    n += tag[i].p != NULL && tag[i].in_eph && tag[i].next == next;
  }
  return n;
}

static void tags_clear(uint16_t next) {
  for(unsigned i = 0; i < EPH_TAGS; i++) {
    if(tag[i].p != NULL && (next == EPH_NONE || tag[i].next == next)) {
      tag[i].p = NULL;
    }
  }
}

static void flush_cb(uint16_t next) {
  struct nbr_ent *e = nbr_get(next, NULL);
  if(e != NULL && !tsch_is_locked()) {
    tsch_queue_free_packets_to(&e->addr);
    tags_clear(next);
  }
}

/* Orchestra unicast offsets (Rx at h(self), shared Tx at h(nbr)). */
static eph_mask_t orchestra_uc_mask(void) {
  eph_mask_t m = (eph_mask_t)1u << eph_h(self_id);
  struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(1);
  if(sf != NULL) {
    for(struct tsch_link *l = list_head(sf->links_list); l != NULL; l = list_item_next(l)) {
      if(l->timeslot < EPH_L) {
        m |= (eph_mask_t)1u << l->timeslot;
      }
    }
  }
  return m;
}

/* Orchestra unicast Rx offsets h(n) of all IPv6 neighbours. */
static eph_mask_t nbr_rx_mask(void) {
  eph_mask_t m = 0;
  for(uip_ds6_nbr_t *nb = uip_ds6_nbr_head(); nb != NULL; nb = uip_ds6_nbr_next(nb)) {
    const uip_lladdr_t *ll = uip_ds6_nbr_get_ll(nb);
    if(ll != NULL) {
      m |= (eph_mask_t)1u << eph_h(((const uint8_t *)ll)[LINKADDR_SIZE - 1]);
    }
  }
  return m;
}

static eph_mask_t inst_tx_to(uint16_t next) {
  eph_mask_t m = 0;
  for(unsigned i = 0; i < EPH_L; i++) {
    if(inst[i] == next) {
      m |= (eph_mask_t)1u << i;
    }
  }
  return m;
}

/* Is the installed Tx cell at offset b used in the slotframe of ASN a? */
static int rot_active(unsigned b, const struct tsch_asn_t *a) {
  uint16_t nx = b < EPH_L ? inst[b] : EPH_NONE;
  if(nx == EPH_NONE || nx == CELL_RX) {
    return 0;
  }
  return (eph_tx_active(self_id, nx, inst_tx_to(nx), a->ls4b / EPH_L) >> b) & 1u;
}

/* Installs / removes links so that the installed cells equal the wanted ones. */
static void sync_cells(void) {
  uint16_t want[EPH_L];
  eph_mask_t rx;
  struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(EPH_HANDLE);
  if(sf == NULL) {
    sf = tsch_schedule_add_slotframe(EPH_HANDLE, EPH_L);
    if(sf == NULL) {
      return;
    }
  }
  (void)eph_cells_wanted(&tab, self_id, want, &rx);
  /* Safety net: keep the Tx cells of a neighbour with ephemeral-bound frames. */
  for(unsigned i = 0; i < EPH_NBR; i++) {
    if(nbr[i].id != 0 && nbr[i].last_mask != 0 && queued_eph(nbr[i].id) > 0) {
      int has = 0;
      for(unsigned b = 0; b < EPH_L; b++) {
        has |= want[b] == nbr[i].id;
      }
      if(!has) {
        pqcw_eph_cnt.orphan_cells++;
        for(unsigned b = 0; b < EPH_L; b++) {
          if((nbr[i].last_mask & ((eph_mask_t)1u << b)) && want[b] == EPH_NONE) {
            want[b] = nbr[i].id;
            rx &= ~((eph_mask_t)1u << b);
          }
        }
      }
    }
  }
  if(rx & ~eph_rx_set(self_id)) {
    rx &= eph_rx_set(self_id);
  }
  for(unsigned b = 0; b < EPH_L; b++) {
    uint16_t w = want[b] != EPH_NONE ? want[b]
               : (rx & ((eph_mask_t)1u << b)) ? CELL_RX : EPH_NONE;
    if(w == inst[b]) {
      continue;
    }
    if(inst[b] != EPH_NONE) {
      if(!tsch_schedule_remove_link_by_offsets(sf, b, inst_choff[b])) {
        pqcw_eph_cnt.rm_fail++;
        continue;
      }
      inst[b] = EPH_NONE;
      n_inst--;
    }
    if(w == CELL_RX) {
      uint8_t co = choff_of(&linkaddr_node_addr);
      if(tsch_schedule_add_link(sf, LINK_OPTION_RX, LINK_TYPE_NORMAL, &tsch_broadcast_address,
                                b, co, 1) != NULL) {
        inst[b] = CELL_RX;
        inst_choff[b] = co;
        n_inst++;
      } else {
        pqcw_eph_cnt.add_fail++;
      }
    } else if(w != EPH_NONE) {
      struct nbr_ent *e = nbr_get(w, NULL);
      uint8_t co;
      if(e == NULL) {
        continue;
      }
      co = choff_of(&e->addr);
      /* Broadcast address, as Orchestra's receiver-based Tx cells: a Tx link
         with the neighbour's address would raise its tx_links_count, and
         TSCH would then no longer serve its queue in Orchestra's shared
         broadcast-address Tx cells (tsch_queue_get_unicast_packet_for_any). */
      if(tsch_schedule_add_link(sf, LINK_OPTION_TX | LINK_OPTION_SHARED, LINK_TYPE_NORMAL,
                                &tsch_broadcast_address, b, co, 1) != NULL) {
        inst[b] = w;
        inst_choff[b] = co;
        n_inst++;
      } else {
        pqcw_eph_cnt.add_fail++;
      }
    }
  }
}

/* ------------------------------------------------------------------ */
/* PQ-Frag datagram in uip_buf                                          */
/* ------------------------------------------------------------------ */
struct pqf_view {
  uint8_t type, block_cnt;
  uint16_t sid, dg;
  uint8_t msg;
  uint16_t src, dst;
};

static int parse_uip(struct pqf_view *v) {
  uint8_t proto;
  const uint8_t *udp, *h;
  if(uip_len < UIP_IPH_LEN + UIP_UDPH_LEN + PQF_HDR_LEN || (UIP_IP_BUF->vtc & 0xf0) != 0x60) {
    return 0;
  }
  udp = uipbuf_get_last_header(uip_buf, uip_len, &proto);
  if(udp == NULL || proto != UIP_PROTO_UDP ||
     udp + UIP_UDPH_LEN + PQF_HDR_LEN > uip_buf + uip_len) {
    return 0;
  }
  if(((udp[2] << 8) | udp[3]) != EPH_PORT) {
    return 0;
  }
  h = udp + UIP_UDPH_LEN;
  v->type = h[0] >> 4;
  v->sid = (uint16_t)((h[1] << 8) | h[2]);
  v->msg = h[3] >> 4;
  v->dg = (uint16_t)(((h[3] & 0x0f) << 8) | h[4]); /* round, block_idx */
  v->block_cnt = h[5];
  v->src = UIP_IP_BUF->srcipaddr.u8[15];
  v->dst = UIP_IP_BUF->destipaddr.u8[15];
  return v->type >= PQF_T_DATA && v->type <= PQF_T_ACK;
}

static eph_key_t key_of(uint16_t src, uint16_t sid, uint8_t msg) {
  eph_key_t k;
  k.src = src;
  k.sid = sid;
  k.msg = msg;
  return k;
}

/* Table-full refusal, logged once per (role, transfer, next hop) run. */
static void log_full(uint8_t role, eph_key_t k, uint16_t next) {
  static struct {
    uint8_t role;
    eph_key_t k;
    uint16_t next;
  } last;
  if(last.role == role && last.next == next && last.k.src == k.src && last.k.sid == k.sid &&
     last.k.msg == k.msg) {
    return;
  }
  last.role = role;
  last.k = k;
  last.next = next;
  printf("PQCW_EPF id=%u role=%u src=%u sid=%u msg=%u next=%u\n", node_id, role, k.src, k.sid,
         k.msg, next);
}

/* Per-record line when a record leaves ACTIVE. */
static void end_hook(const eph_rec_t *r, uint32_t now) {
  printf("PQCW_EPR id=%u role=%u src=%u sid=%u msg=%u next=%u cause=%u cand=%u conf=%u"
         " dgc=%u ndg=%u bnd=%u gap=%lu dur=%lu\n", node_id, r->role, r->key.src, r->key.sid,
         r->key.msg, r->next, r->cause, eph_popcount(r->mask), r->dg_conf != 0, r->dg_conf,
         r->n_dg, r->n_bound, (unsigned long)r->gap_ms, (unsigned long)(now - r->t_start));
}

/* ------------------------------------------------------------------ */
int
pqcw_eph_packet_ready(void)
{
  int r = orchestra_callback_packet_ready();
  const linkaddr_t *ra = packetbuf_addr(PACKETBUF_ADDR_RECEIVER);
  struct pqf_view v;
  uint16_t next;
  pend.valid = 0;
  if(!started || packetbuf_datalen() == 0 ||
     packetbuf_attr(PACKETBUF_ATTR_FRAME_TYPE) != FRAME802154_DATAFRAME ||
     linkaddr_cmp(ra, &linkaddr_null) || linkaddr_cmp(ra, &tsch_eb_address) ||
     linkaddr_cmp(ra, &tsch_broadcast_address) || !parse_uip(&v)) {
    return r;
  }
  next = ra->u8[LINKADDR_SIZE - 1];
  if(v.type == PQF_T_ACK) {
    eph_end(&tab, now_ms(), key_of(v.dst, v.sid, v.msg), EPH_REL_SUCCESS);
    sync_cells();
    return r;
  }
  if(v.type != PQF_T_DATA) {
    return r;
  }
  if(v.src == self_id) {
    /* source: block count from the PQ-Frag metadata interface */
    v.block_cnt = (own.valid && own.sid == v.sid && own.msg == v.msg) ? own.block_cnt : 0;
  }
  {
    eph_key_t k = key_of(v.src, v.sid, v.msg);
    uint32_t full0 = tab.st.res_full;
    eph_rec_t *rec = eph_tx_seen(&tab, now_ms(), k, v.block_cnt, next);
    struct nbr_ent *e;
    if(tab.st.res_full != full0) {
      log_full(EPH_ROLE_TX, k, next);
    }
    if(rec == NULL || (e = nbr_get(next, ra)) == NULL) {
      return r;
    }
    if(!rec->mask_set) {
      eph_mask_t m = eph_tx_mask_to(&tab, next);
      if(m == 0) {
        uint16_t cn[EPH_L];
        eph_mask_t rx, ex;
        (void)eph_cells_wanted(&tab, self_id, cn, &rx);
        ex = orchestra_uc_mask() | rx | eph_tx_mask_others(&tab, next);
        if(PQCW_EPH_NBR_EXCL) {
          eph_mask_t nm = nbr_rx_mask();
          pqcw_eph_cnt.nbr_excl_cells += eph_popcount(eph_tx_cand(self_id, next, ex) & nm);
          ex |= nm;
        }
        m = eph_tx_cand(self_id, next, ex);
      }
      eph_set_mask(&tab, rec, m);
      if(m != 0) {
        e->last_mask = m;
      }
      sync_cells();
    }
    eph_frame_queued(rec, now_ms(), v.dg, (unsigned)(v.dg & 0xffu) + 1u >= v.block_cnt);
    pend.valid = 1;
    pend.key = k;
    pend.next = next;
    pend.in_eph = 0;
    pend.gen = rec->gen;
    pend.ob.sf = packetbuf_attr(PACKETBUF_ATTR_TSCH_SLOTFRAME);
    pend.ob.ts = packetbuf_attr(PACKETBUF_ATTR_TSCH_TIMESLOT);
    pend.ob.co = packetbuf_attr(PACKETBUF_ATTR_TSCH_CHANNEL_OFFSET);
    if(!e->noack_stop && eph_bind(&tab, now_ms(), k, next) && inst_tx_to(next) != 0) {
      packetbuf_set_attr(PACKETBUF_ATTR_TSCH_SLOTFRAME, EPH_HANDLE);
      packetbuf_set_attr(PACKETBUF_ATTR_TSCH_TIMESLOT, 0xffff);
      packetbuf_set_attr(PACKETBUF_ATTR_TSCH_CHANNEL_OFFSET, 0xffff);
      pend.in_eph = 1;
      pqcw_eph_cnt.bound++;
      if(rec->n_bound < 0xffffu) {
        rec->n_bound++;
      }
    } else {
      pqcw_eph_cnt.orch++;
    }
  }
  return r;
}

void
__wrap_tcpip_input(void)
{
  struct pqf_view v;
  if(started && parse_uip(&v)) {
    if(v.type == PQF_T_DATA && v.block_cnt >= EPH_B_MIN) {
      eph_key_t k = key_of(v.src, v.sid, v.msg);
      uint32_t full0 = tab.st.res_full;
      if(eph_rx_seen(&tab, now_ms(), k, v.block_cnt, (uint8_t)(v.dg & 0xffu)) != NULL) {
        sync_cells();
      }
      if(tab.st.res_full != full0) {
        log_full(EPH_ROLE_RX, k, EPH_NONE);
      }
    } else if(v.type == PQF_T_ACK) {
      eph_end(&tab, now_ms(), key_of(v.dst, v.sid, v.msg), EPH_REL_SUCCESS);
      sync_cells();
    }
  }
  __real_tcpip_input();
}

/* ------------------------------------------------------------------ */
/* Queue events (from pqcw-queue-probe.c)                              */
/* ------------------------------------------------------------------ */
void
pqcw_eph_on_add(const struct tsch_packet *p)
{
  if(!pend.valid || p == NULL) {
    return;
  }
  for(unsigned i = 0; i < EPH_TAGS; i++) {
    if(tag[i].p == p || tag[i].p == NULL) {
      tag[i].p = p;
      tag[i].key = pend.key;
      tag[i].next = pend.next;
      tag[i].in_eph = pend.in_eph;
      tag[i].gen = pend.gen;
      tag[i].ob = pend.ob;
      break;
    }
  }
  /* all frames of a datagram carry the same tag: pend stays valid until the
     next packet_ready call */
}

void
pqcw_eph_on_sent(const struct tsch_packet *p, const struct tsch_link *link, uint8_t status)
{
  if(link != NULL && link->slotframe_handle == EPH_HANDLE) {
    pqcw_eph_cnt.att++;
    pqcw_eph_cnt.att_ok += status == MAC_TX_OK;
    pqcw_eph_cnt.att_noack += status == MAC_TX_NOACK;
    for(unsigned i = 0; p != NULL && i < EPH_TAGS; i++) {
      struct nbr_ent *e;
      if(tag[i].p != p) {
        continue;
      }
      if((e = nbr_get(tag[i].next, NULL)) != NULL) {
        if(status == MAC_TX_NOACK) {
          if(e->noack_run < 0xff && ++e->noack_run >= EPH_NOACK_STOP && !e->noack_stop) {
            e->noack_stop = 1; /* no further ephemeral attempt to it (for_any) */
            pqcw_eph_cnt.noack_stops++;
          }
        } else if(status == MAC_TX_OK) {
          e->noack_run = 0;
        }
      }
      break;
    }
  }
}

/* Link-stats filter (Section 2.6.8), called with the frame in packetbuf
   (tsch_tx_process_pending): a frame bound to the ephemeral slotframe made
   all its attempts in ephemeral cells, so its NOACKs are not counted; a
   successful one counts as one acknowledged transmission. Returns 0 if
   link-stats must not be updated. */
int
pqcw_eph_ls_filter(int status, int *numtx)
{
  if(packetbuf_attr(PACKETBUF_ATTR_TSCH_SLOTFRAME) != EPH_HANDLE) {
    return 1;
  }
  if(status == MAC_TX_OK) {
    pqcw_eph_cnt.ls_eph_ok++;
    pqcw_eph_cnt.ls_eph_noack_tx += *numtx > 1 ? (uint32_t)(*numtx - 1) : 0u;
    *numtx = 1;
    return 1;
  }
  pqcw_eph_cnt.ls_eph_skip++;
  pqcw_eph_cnt.ls_eph_noack_tx += *numtx > 0 ? (uint32_t)*numtx : 0u;
  return 0;
}

/* Re-bind the queued ephemeral-bound frames to `next` to their Orchestra
   cells (under the TSCH lock). Returns 0 if TSCH could not be locked. */
static int rebind_to_orchestra(uint16_t next) {
  if(!tsch_get_lock()) {
    return 0;
  }
  for(unsigned i = 0; i < EPH_TAGS; i++) {
    if(tag[i].p != NULL && tag[i].in_eph && tag[i].next == next) {
      struct queuebuf *qb = tag[i].p->qb;
      queuebuf_to_packetbuf(qb);
      packetbuf_set_attr(PACKETBUF_ATTR_TSCH_SLOTFRAME, tag[i].ob.sf);
      packetbuf_set_attr(PACKETBUF_ATTR_TSCH_TIMESLOT, tag[i].ob.ts);
      packetbuf_set_attr(PACKETBUF_ATTR_TSCH_CHANNEL_OFFSET, tag[i].ob.co);
      queuebuf_update_attr_from_packetbuf(qb);
      tag[i].in_eph = 0;
      pqcw_eph_cnt.rebind++;
    }
  }
  tsch_release_lock();
  return 1;
}

void
pqcw_eph_on_free(const struct tsch_packet *p)
{
  for(unsigned i = 0; p != NULL && i < EPH_TAGS; i++) {
    if(tag[i].p == p) {
      eph_frame_done(&tab, now_ms(), tag[i].key, tag[i].next, p->ret == MAC_TX_OK,
                     tag[i].in_eph, tag[i].gen);
      tag[i].p = NULL;
      break;
    }
  }
}

/* ------------------------------------------------------------------ */
/* Link selection wrapper                                               */
/* ------------------------------------------------------------------ */
static void cw_note(uint16_t next, uint32_t sfn, int lost) {
  struct nbr_ent *e = nbr_get(next, NULL);
  unsigned b = sfn % EPH_CW;
  if(e == NULL) {
    return;
  }
  if(e->cw_sfn[b] != sfn) {
    e->cw_sfn[b] = sfn;
    e->cw_sch[b] = 0;
    e->cw_lost[b] = 0;
  }
  if(e->cw_sch[b] < 0xff) {
    e->cw_sch[b]++;
    e->cw_lost[b] += lost != 0;
  }
}

static struct tsch_link *link_at(uint16_t handle, const struct tsch_asn_t *a, uint8_t opt) {
  struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(handle);
  uint16_t ts;
  if(sf == NULL) {
    return NULL;
  }
  ts = TSCH_ASN_MOD(*a, sf->size);
  for(struct tsch_link *l = list_head(sf->links_list); l != NULL; l = list_item_next(l)) {
    if(l->timeslot == ts && (opt == 0 || (l->link_options & opt))) {
      return l;
    }
  }
  return NULL;
}

/* An ephemeral Tx cell (broadcast address) serves only the queue of the
   neighbour it was installed for; every other link: unchanged. */
struct tsch_packet *__real_tsch_queue_get_unicast_packet_for_any(struct tsch_neighbor **n,
                                                                 struct tsch_link *link);
struct tsch_packet *
__wrap_tsch_queue_get_unicast_packet_for_any(struct tsch_neighbor **n, struct tsch_link *link)
{
  if(link != NULL && link->slotframe_handle == EPH_HANDLE) {
    uint16_t nx = link->timeslot < EPH_L ? inst[link->timeslot] : EPH_NONE;
    struct nbr_ent *e;
    struct tsch_neighbor *tn;
    struct tsch_packet *p;
    if(nx == EPH_NONE || nx == CELL_RX || !rot_active(link->timeslot,
                                                        eval_set ? &eval_asn : &tsch_current_asn) ||
       (e = nbr_get(nx, NULL)) == NULL || e->noack_stop ||
       (tn = tsch_queue_get_nbr(&e->addr)) == NULL) {
      return NULL; /* not this neighbour's cell, or not used in this slotframe */
    }
    p = tsch_queue_get_packet_for_nbr(tn, link);
    if(p != NULL && n != NULL) {
      *n = tn;
    }
    return p;
  }
  return __real_tsch_queue_get_unicast_packet_for_any(n, link);
}

/* Mirrors get_packet_and_neighbor_for_link() of tsch-slot-operation.c
   (without the join-channel check): does a Tx link have a frame to send? */
static int has_packet(struct tsch_link *l) {
  struct tsch_neighbor *n, *m;
  if(!(l->link_options & LINK_OPTION_TX)) {
    return 0;
  }
  if((l->link_type == LINK_TYPE_ADVERTISING || l->link_type == LINK_TYPE_ADVERTISING_ONLY) &&
     tsch_queue_get_packet_for_dest_addr(&tsch_eb_address, l) != NULL) {
    return 1;
  }
  if(l->link_type == LINK_TYPE_ADVERTISING_ONLY) {
    return 0;
  }
  n = tsch_queue_get_nbr(&l->addr);
  if(n != NULL && tsch_queue_get_packet_for_nbr(n, l) != NULL) {
    return 1;
  }
  return n != NULL && n->is_broadcast && tsch_queue_get_unicast_packet_for_any(&m, l) != NULL;
}

/* The link TSCH will execute at this timeslot, as far as known when the slot
   is scheduled: the selected link, or the backup Rx link if the selected
   link is Tx-only without a frame (tsch-slot-operation.c). */
static struct tsch_link *effective(struct tsch_link *l, struct tsch_link *backup) {
  if(l->link_options & LINK_OPTION_TX && !has_packet(l) && backup != NULL &&
     (!(l->link_options & LINK_OPTION_RX) || backup->slotframe_handle < l->slotframe_handle)) {
    return backup;
  }
  return l;
}

struct tsch_link *
__wrap_tsch_schedule_get_next_active_link(struct tsch_asn_t *asn, uint16_t *time_offset,
                                          struct tsch_link **backup_link)
{
  struct tsch_link *l = __real_tsch_schedule_get_next_active_link(asn, time_offset, backup_link);
  struct tsch_link *e, *ucrx, *eff;
  struct tsch_asn_t a;
  if(l == NULL || time_offset == NULL) {
    return l;
  }
  a = *asn;
  TSCH_ASN_INC(a, *time_offset);
  eval_asn = a;
  eval_set = 1;
  eff = effective(l, backup_link != NULL ? *backup_link : NULL);
  eval_set = 0;
  ucrx = link_at(1, &a, LINK_OPTION_RX);
  if(ucrx != NULL && eff != ucrx && eff->slotframe_handle < 4) {
    pqcw_eph_cnt.ucrx_lost[eff->slotframe_handle]++;
    printf("PQCW_RXL id=%u asn=%lu by=%u\n", node_id, (unsigned long)a.ls4b,
           eff->slotframe_handle);
  }
  if(n_inst == 0 || (e = link_at(EPH_HANDLE, &a, 0)) == NULL) {
    return l;
  }
  {
    int etx = (e->link_options & LINK_OPTION_TX) != 0;
    uint16_t next = etx && e->timeslot < EPH_L ? inst[e->timeslot] : EPH_NONE;
    uint32_t sfn = a.ls4b / EPH_L;
    int wf;
    if(etx && !rot_active(e->timeslot, &a)) {
      /* candidate cell not used in this slotframe: no frame (for_any), TSCH
         runs the backup Rx link if any; not an opportunity */
      pqcw_eph_cnt.rot_idle++;
      return l;
    }
    wf = etx && queued_eph(next) > 0;
    if(etx) {
      pqcw_eph_cnt.opp++;
      pqcw_eph_cnt.opp_f += wf;
    }
    if(l == e) {
      struct tsch_link *ebrx = link_at(0, &a, LINK_OPTION_RX);
      if(etx && ebrx != NULL && PQCW_EPH_EB_GUARD) {
        /* EB guard: the time source's EB Rx cell instead of the ephemeral Tx */
        pqcw_eph_cnt.guard_skips++;
        pqcw_eph_cnt.guard_f += wf;
        cw_note(next, sfn, 1);
        if(backup_link != NULL) {
          *backup_link = NULL;
        }
        return ebrx;
      }
      if(etx) {
        pqcw_eph_cnt.tx_occ++;
        cw_note(next, sfn, 0);
      } else {
        pqcw_eph_cnt.rx_occ++;
      }
      for(uint16_t h = 0; h < 3; h++) {
        if(link_at(h, &a, 0) != NULL) {
          pqcw_eph_cnt.won[h][etx ? 0 : 1]++;
        }
      }
    } else if(eff == e) {
      /* ephemeral Rx cell used as the backup of an idle Tx link */
      pqcw_eph_cnt.rx_occ++;
      if(eff->slotframe_handle == EPH_HANDLE && l->slotframe_handle < 3) {
        pqcw_eph_cnt.won[l->slotframe_handle][1]++;
      }
    } else {
      if(eff->slotframe_handle < 3) {
        pqcw_eph_cnt.lost[eff->slotframe_handle][etx ? 0 : 1]++;
        if(wf) {
          pqcw_eph_cnt.lost_f[eff->slotframe_handle]++;
        }
      }
      if(etx) {
        cw_note(next, sfn, 1);
      }
    }
  }
  return l;
}

/* ------------------------------------------------------------------ */
/* Pacing                                                               */
/* ------------------------------------------------------------------ */
uint32_t
pqcw_eph_pace_ms(uint16_t sid, uint8_t msg, uint8_t k)
{
  const eph_rec_t *r = eph_tx_rec(&tab, key_of(self_id, sid, msg));
  struct nbr_ent *e;
  const struct link_stats *ls;
  uint16_t etx = 128, c = 0;
  uint32_t slots, ms;
  if(r == NULL || !r->confirmed || r->mask == 0 || (e = nbr_get(r->next, NULL)) == NULL) {
    return 0;
  }
  if(e->cw_conf != r->t_conf) {
    /* window restarts at every hop (re)confirmation */
    e->cw_conf = r->t_conf;
    memset(e->cw_sfn, 0, sizeof(e->cw_sfn));
  }
  {
    uint32_t cur = tsch_current_asn.ls4b / EPH_L, sch = 0, lost = 0;
    unsigned valid = 0;
    for(unsigned b = 0; b < EPH_CW; b++) {
      if(e->cw_sfn[b] != 0 && cur - e->cw_sfn[b] < EPH_CW) {
        valid++;
        sch += e->cw_sch[b];
        lost += e->cw_lost[b];
      }
    }
    if(valid == EPH_CW && sch > 0) {
      c = (uint16_t)(lost * 1000u / sch);
    }
  }
  ls = link_stats_from_lladdr(&e->addr);
  if(ls != NULL && ls->etx != 0) {
    etx = ls->etx;
  }
  {
    unsigned n = eph_popcount(r->mask);
    slots = eph_pace_slots(k, etx, (uint8_t)(n > EPH_N ? EPH_N : n), c, EPH_BETA_X100);
  }
  ms = slots * 10u;
  pqcw_eph_cnt.pace_n++;
  pqcw_eph_cnt.pace_sum_ms += ms;
  if(ms > pqcw_eph_cnt.pace_max_ms) {
    pqcw_eph_cnt.pace_max_ms = ms;
  }
  return ms;
}

/* ------------------------------------------------------------------ */
static void meta_cb(const pqf_meta_t *m) {
  switch(m->ev) {
  case PQF_META_TX_START:
    own.valid = 1;
    own.sid = m->session_id;
    own.msg = m->msg_id;
    own.block_cnt = m->block_cnt;
    pqcw_eph_cnt.meta_start++;
    break;
  case PQF_META_TX_DONE:
  case PQF_META_TX_FAILED:
    eph_end(&tab, now_ms(), key_of(self_id, m->session_id, m->msg_id),
            m->ev == PQF_META_TX_DONE ? EPH_REL_SUCCESS : EPH_REL_FAILED);
    if(m->ev == PQF_META_TX_DONE) {
      pqcw_eph_cnt.meta_done++;
    } else {
      pqcw_eph_cnt.meta_failed++;
    }
    if(own.valid && own.sid == m->session_id && own.msg == m->msg_id) {
      own.valid = 0;
    }
    if(started) {
      sync_cells();
    }
    break;
  case PQF_META_RX_COMPLETE:
    pqcw_eph_cnt.meta_rx++;
    break;
  default:
    break;
  }
}

static void tick(void *ptr) {
  uint32_t now = now_ms();
  (void)ptr;
  if(!tsch_is_associated) {
    if(was_assoc) {
      pqcw_eph_cnt.leaves++;
      eph_leave(&tab, now);
      tags_clear(EPH_NONE); /* tsch_reset() flushed the queues */
      last_parent = EPH_NONE;
    }
    was_assoc = 0;
  } else {
    was_assoc = 1;
    if(!NETSTACK_ROUTING.node_is_root()) {
      uint16_t p = EPH_NONE;
      if(curr_instance.used && curr_instance.dag.preferred_parent != NULL) {
        const linkaddr_t *pa = rpl_neighbor_get_lladdr(curr_instance.dag.preferred_parent);
        if(pa != NULL) {
          p = pa->u8[LINKADDR_SIZE - 1];
        }
      }
      if(p != last_parent && last_parent != EPH_NONE) {
        pqcw_eph_cnt.path_parent++;
        eph_path_change(&tab, now, last_parent);
      }
      last_parent = p;
    }
    for(unsigned i = 0; i < EPH_N_RES; i++) {
      const eph_rec_t *r = &tab.rec[i];
      struct nbr_ent *e;
      if(r->state == EPH_ST_ACTIVE && r->role == EPH_ROLE_TX &&
         (e = nbr_get(r->next, NULL)) != NULL &&
         uip_ds6_nbr_ll_lookup((const uip_lladdr_t *)&e->addr) == NULL) {
        pqcw_eph_cnt.path_nbr++;
        eph_path_change(&tab, now, r->next);
      }
    }
  }
  for(unsigned i = 0; i < EPH_NBR; i++) {
    if(nbr[i].id != 0 && nbr[i].noack_stop) {
      eph_noack_end(&tab, now, nbr[i].id);
      if(rebind_to_orchestra(nbr[i].id)) {
        nbr[i].noack_stop = 0;
        nbr[i].noack_run = 0;
      } else {
        pqcw_eph_cnt.rebind_wait++;
      }
    }
  }
  eph_tick(&tab, now, queued_eph, flush_cb);
  /* orphaned ephemeral-bound frames (no record, e.g. a flush refused while
     TSCH was locked): flush again */
  for(unsigned i = 0; i < EPH_NBR; i++) {
    if(nbr[i].id != 0 && queued_eph(nbr[i].id) > 0 && eph_tx_mask_to(&tab, nbr[i].id) == 0 &&
       !tsch_is_locked()) {
      pqcw_eph_cnt.orphan_flush++;
      flush_cb(nbr[i].id);
    }
  }
  sync_cells();
  ctimer_reset(&tick_ct);
}

void
pqcw_eph_init(void)
{
  if(started) {
    return;
  }
  eph_init(&tab);
  self_id = linkaddr_node_addr.u8[LINKADDR_SIZE - 1];
  for(unsigned i = 0; i < EPH_L; i++) {
    inst[i] = EPH_NONE;
  }
  pqf_set_meta_hook(meta_cb);
  eph_set_end_hook(end_hook);
  started = 1;
  ctimer_set(&tick_ct, CLOCK_SECOND / 4, tick, NULL);
}

void
pqcw_eph_print(const char *tag_s)
{
  const struct pqcw_eph_cnt *c = &pqcw_eph_cnt;
  const eph_stats_t *s = &tab.st;
  uint16_t want[EPH_L];
  eph_mask_t rx;
  unsigned qe = 0, wanted = eph_cells_wanted(&tab, self_id, want, &rx);
  for(unsigned i = 0; i < EPH_TAGS; i++) {
    qe += tag[i].p != NULL && tag[i].in_eph;
  }
  printf("PQCW_EPH id=%u tag=%s live=%u cells=%u wanted=%u qeph=%u inst_tx=%lu inst_rx=%lu"
         " rel_ok=%lu rel_idle=%lu rel_max=%lu rel_path=%lu rel_leave=%lu rel_newer=%lu"
         " rel_fail=%lu freed=%lu res_full=%lu drain_done=%lu drain_flush=%lu confirms=%lu"
         " unconfirms=%lu cells_short=%lu rel_last=%lu rel_pidle=%lu rel_noack=%lu\n",
         node_id, tag_s, eph_live(&tab), n_inst, wanted, qe, (unsigned long)s->installs_tx,
         (unsigned long)s->installs_rx, (unsigned long)s->released[EPH_REL_SUCCESS],
         (unsigned long)s->released[EPH_REL_IDLE], (unsigned long)s->released[EPH_REL_MAX],
         (unsigned long)s->released[EPH_REL_PATH], (unsigned long)s->released[EPH_REL_LEAVE],
         (unsigned long)s->released[EPH_REL_NEWER], (unsigned long)s->released[EPH_REL_FAILED],
         (unsigned long)s->freed, (unsigned long)s->res_full, (unsigned long)s->drain_done,
         (unsigned long)s->drain_flush, (unsigned long)s->confirms, (unsigned long)s->unconfirms,
         (unsigned long)s->cells_short, (unsigned long)s->released[EPH_REL_LAST],
         (unsigned long)s->released[EPH_REL_PIDLE], (unsigned long)s->released[EPH_REL_NOACK]);
  printf("PQCW_EPU id=%u tag=%s bound=%lu orch=%lu tx_occ=%lu rx_occ=%lu att=%lu att_ok=%lu"
         " att_noack=%lu lost_eb_tx=%lu lost_eb_rx=%lu lost_uc_tx=%lu lost_uc_rx=%lu"
         " lost_cm_tx=%lu lost_cm_rx=%lu won_eb_tx=%lu won_eb_rx=%lu won_uc_tx=%lu"
         " won_uc_rx=%lu won_cm_tx=%lu won_cm_rx=%lu guard_skips=%lu ucrx_lost_eb=%lu"
         " ucrx_lost_uc=%lu ucrx_lost_cm=%lu ucrx_lost_eph=%lu add_fail=%lu rm_fail=%lu"
         " orphan_cells=%lu orphan_flush=%lu meta_start=%lu meta_done=%lu meta_failed=%lu"
         " meta_rx=%lu pace_n=%lu pace_sum_ms=%lu pace_max_ms=%lu path_parent=%lu"
         " path_nbr=%lu leaves=%lu opp=%lu opp_f=%lu lost_f_eb=%lu lost_f_uc=%lu"
         " lost_f_cm=%lu guard_f=%lu rot_idle=%lu ls_eph_ok=%lu ls_eph_skip=%lu"
         " ls_eph_noack_tx=%lu noack_stops=%lu rebind=%lu rebind_wait=%lu nbr_excl=%lu\n",
         node_id, tag_s, (unsigned long)c->bound, (unsigned long)c->orch,
         (unsigned long)c->tx_occ, (unsigned long)c->rx_occ, (unsigned long)c->att,
         (unsigned long)c->att_ok, (unsigned long)c->att_noack,
         (unsigned long)c->lost[0][0], (unsigned long)c->lost[0][1],
         (unsigned long)c->lost[1][0], (unsigned long)c->lost[1][1],
         (unsigned long)c->lost[2][0], (unsigned long)c->lost[2][1],
         (unsigned long)c->won[0][0], (unsigned long)c->won[0][1],
         (unsigned long)c->won[1][0], (unsigned long)c->won[1][1],
         (unsigned long)c->won[2][0], (unsigned long)c->won[2][1],
         (unsigned long)c->guard_skips, (unsigned long)c->ucrx_lost[0],
         (unsigned long)c->ucrx_lost[1], (unsigned long)c->ucrx_lost[2],
         (unsigned long)c->ucrx_lost[3], (unsigned long)c->add_fail, (unsigned long)c->rm_fail,
         (unsigned long)c->orphan_cells, (unsigned long)c->orphan_flush,
         (unsigned long)c->meta_start, (unsigned long)c->meta_done,
         (unsigned long)c->meta_failed, (unsigned long)c->meta_rx, (unsigned long)c->pace_n,
         (unsigned long)c->pace_sum_ms, (unsigned long)c->pace_max_ms,
         (unsigned long)c->path_parent, (unsigned long)c->path_nbr, (unsigned long)c->leaves,
         (unsigned long)c->opp, (unsigned long)c->opp_f, (unsigned long)c->lost_f[0],
         (unsigned long)c->lost_f[1], (unsigned long)c->lost_f[2], (unsigned long)c->guard_f,
         (unsigned long)c->rot_idle, (unsigned long)c->ls_eph_ok, (unsigned long)c->ls_eph_skip,
         (unsigned long)c->ls_eph_noack_tx, (unsigned long)c->noack_stops,
         (unsigned long)c->rebind, (unsigned long)c->rebind_wait,
         (unsigned long)c->nbr_excl_cells);
}
