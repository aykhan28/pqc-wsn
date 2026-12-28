/*
 * Unit tests of the ephemeral-cell core (src/transport/ephcell.c, Phase 4.7b
 * Stage 1) and of the PQ-Frag metadata interface.
 *
 * - cell offsets: receiver sets, sender choice, exclusions;
 * - pacing formula;
 * - record life cycle: allocation, hop confirmation, binding guard,
 *   unconfirmation, success / idle / max / path / newer / leave release,
 *   lingering, draining and flushing, full table;
 * - randomized event sequences against a mock schedule and queue: after every
 *   event the cells equal the cells implied by the live records, no
 *   ephemeral-bound frame is ever queued to a neighbour without an ephemeral
 *   Tx cell (stranded frame), and records are conserved
 *   (installs = freed + live); after a leave no record and no cell remain;
 * - Section 2.6.7: release on the last block, early idle release after
 *   K x the measured inter-datagram interval, the end hook, and the rotating
 *   Tx offsets (candidates, per-slotframe subset, exclusions kept);
 * - Section 2.6.8: hop confirmation counts only the record's own frames
 *   (generation), NOACK end of a hop.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "../src/transport/ephcell.h"
#include "../src/transport/pqfrag.h"

static eph_key_t K(uint16_t src, uint16_t sid, uint8_t msg) {
  eph_key_t k;
  k.src = src;
  k.sid = sid;
  k.msg = msg;
  return k;
}

/* ------------------------------------------------------------------ */
static void test_offsets(void) {
  unsigned spread_fail = 0;
  for(uint16_t x = 1; x < 256; x++) {
    eph_mask_t r = eph_rx_set(x);
    CHECK_EQ(eph_popcount(r), EPH_R, "rx set size");
    CHECK(!(r & (1u << eph_h(x))), "rx set excludes h(X) x=%u", x);
    CHECK(r == eph_rx_set(x), "rx set deterministic");
    CHECK(r < (1u << EPH_L), "rx set within slotframe");
    for(uint16_t s = 1; s < 40; s++) {
      eph_mask_t ex = (eph_mask_t)(((uint32_t)s * 2654435761u) & 0x0011u);
      eph_mask_t t = eph_tx_set(s, x, ex);
      eph_mask_t avail = r & ~ex & ~(1u << eph_h(s));
      unsigned want = eph_popcount(avail) < EPH_N ? eph_popcount(avail) : EPH_N;
      CHECK(!(t & ~r), "tx cells subset of R_X");
      CHECK(!(t & ex), "tx cells avoid exclusions");
      CHECK(!(t & (1u << eph_h(s))), "tx cells avoid h(S)");
      CHECK_EQ(eph_popcount(t), want, "tx cell count");
    }
    /* Different senders do not all pick the same cells. */
    {
      eph_mask_t a = eph_tx_set(200, x, 0);
      unsigned same = 0;
      for(uint16_t s = 201; s < 211; s++) {
        same += eph_tx_set(s, x, 0) == a;
      }
      spread_fail += same == 10;
    }
  }
  CHECK_EQ(spread_fail, 0, "receivers where all senders chose identical cells");
}

static void test_pace(void) {
  CHECK_EQ(eph_pace_slots(2, 128, 4, 0, 150), 13, "k=2 ETX=1 n=4 c=0");
  CHECK_EQ(eph_pace_slots(2, 128, 4, 500, 150), 26, "c=0.5 doubles");
  CHECK_EQ(eph_pace_slots(2, 256, 4, 0, 150), 26, "ETX=2 doubles");
  CHECK_EQ(eph_pace_slots(3, 128, 3, 0, 100), 17, "k=3 n=3 beta=1");
  CHECK_EQ(eph_pace_slots(2, 128, 0, 0, 150), 0, "no cells");
  CHECK_EQ(eph_pace_slots(2, 128, 4, 999, 150), 128, "c clipped to 0.9");
}

static unsigned q_val[300];
static unsigned flushes;
static unsigned queued_cb(uint16_t next) { return q_val[next]; }
static void flush_cb(uint16_t next) {
  q_val[next] = 0;
  flushes++;
}

static unsigned conserved(const eph_table_t *t) {
  return t->st.installs_rx + t->st.installs_tx == t->st.freed + eph_live(t);
}

static void test_lifecycle(void) {
  eph_table_t t;
  eph_rec_t *r;
  uint32_t now = 1000;
  eph_key_t k = K(5, 0x1234, 1);
  eph_init(&t);
  memset(q_val, 0, sizeof(q_val));

  CHECK(eph_tx_seen(&t, now, k, EPH_B_MIN - 1, 3) == NULL, "short message not eligible");
  r = eph_tx_seen(&t, now, k, 8, 3);
  CHECK(r != NULL && r->mask_set == 0, "tx record created");
  eph_set_mask(&t, r, eph_tx_set(5, 3, 0));
  CHECK_EQ(eph_popcount(r->mask), EPH_N, "4 cells");
  CHECK(eph_tx_seen(&t, now + 5, k, 8, 3) == r, "same record for the same transfer");
  /* datagram 1: 2 frames */
  eph_frame_queued(r, now, 1, 0);
  eph_frame_queued(r, now, 1, 0);
  CHECK_EQ(r->fpd, 2, "frames per datagram");
  CHECK(!eph_bind(&t, now, k, 3), "not bound before confirmation");
  eph_frame_done(&t, now + 100, k, 3, 1, 0, r->gen);
  eph_frame_done(&t, now + 200, k, 3, 1, 0, r->gen);
  CHECK(!r->confirmed, "2 frames < 2*fpd-1");
  eph_frame_done(&t, now + 300, k, 3, 0, 0, r->gen);
  CHECK_EQ(r->ok_run, 0, "failure resets run");
  for(int i = 0; i < 3; i++) {
    eph_frame_done(&t, now + 400 + (uint32_t)i, k, 3, 1, 0, r->gen);
  }
  CHECK(r->confirmed, "confirmed after 3 consecutive ACKs");
  CHECK(!eph_bind(&t, now + 403, k, 3), "guard after confirmation");
  CHECK(eph_bind(&t, now + 402 + EPH_GUARD_MS, k, 3), "bound after guard");
  CHECK(!eph_bind(&t, now + 402 + EPH_GUARD_MS, k, 4), "not bound to another next hop");
  CHECK(eph_tx_rec(&t, k) == r, "pacing record");
  eph_frame_done(&t, now + 1000, k, 3, 0, 0, r->gen);
  CHECK(r->confirmed, "Orchestra frame loss keeps confirmation");
  eph_frame_done(&t, now + 1001, k, 3, 0, 1, r->gen);
  CHECK(!r->confirmed, "ephemeral frame loss unconfirms");
  CHECK_EQ(t.st.unconfirms, 1, "unconfirm counted");

  /* success -> draining -> freed when the queue is empty */
  eph_end(&t, now + 2000, k, EPH_REL_SUCCESS);
  CHECK_EQ(r->state, EPH_ST_DRAINING, "success drains");
  CHECK(!eph_bind(&t, now + 2000, k, 3), "draining record not bound");
  CHECK(eph_tx_seen(&t, now + 2001, k, 8, 3) == NULL, "late frame after success: Orchestra");
  q_val[3] = 2;
  eph_tick(&t, now + 2100, queued_cb, flush_cb);
  CHECK_EQ(r->state, EPH_ST_DRAINING, "still draining with frames queued");
  {
    uint16_t cn[EPH_L];
    eph_mask_t rx;
    CHECK_EQ(eph_cells_wanted(&t, 5, cn, &rx), EPH_N, "draining keeps its cells");
  }
  q_val[3] = 0;
  eph_tick(&t, now + 2200, queued_cb, flush_cb);
  CHECK_EQ(r->state, EPH_ST_FREE, "drained");
  CHECK_EQ(t.st.drain_done, 1, "drain_done");
  CHECK_EQ(t.st.released[EPH_REL_SUCCESS], 1, "success counted");
  CHECK(conserved(&t), "conserved");

  /* drain timeout -> flush */
  k = K(5, 0x1234, 2);
  r = eph_tx_seen(&t, now, k, 8, 3);
  eph_set_mask(&t, r, eph_tx_set(5, 3, 0));
  eph_path_change(&t, now + 10, 3);
  CHECK_EQ(r->state, EPH_ST_DRAINING, "path change drains");
  q_val[3] = 1;
  flushes = 0;
  eph_tick(&t, now + 10 + EPH_DRAIN_MS - 1, queued_cb, flush_cb);
  CHECK_EQ(flushes, 0, "no flush before drain time");
  eph_tick(&t, now + 10 + EPH_DRAIN_MS, queued_cb, flush_cb);
  CHECK_EQ(flushes, 1, "flush at drain time");
  CHECK_EQ(r->state, EPH_ST_FREE, "freed after flush");
  CHECK_EQ(t.st.drain_flush, 1, "drain_flush");
  CHECK_EQ(t.st.released[EPH_REL_PATH], 1, "path counted");

  /* path change by a different next hop of the same transfer */
  k = K(5, 0x1234, 3);
  r = eph_tx_seen(&t, now, k, 8, 3);
  eph_set_mask(&t, r, eph_tx_set(5, 3, 0));
  {
    eph_rec_t *r2 = eph_tx_seen(&t, now + 1, k, 8, 7);
    CHECK(r2 != NULL && r2 != r, "new record for the new next hop");
    CHECK_EQ(r->state, EPH_ST_DRAINING, "old next hop drains");
    CHECK_EQ(t.st.released[EPH_REL_PATH], 2, "second path release");
    eph_set_mask(&t, r2, eph_tx_set(5, 7, eph_tx_mask_others(&t, 7)));
    CHECK(!(r2->mask & r->mask), "cells of two next hops disjoint");
  }
  /* newer message of the same session ends both */
  {
    eph_key_t k4 = K(5, 0x1234, 4);
    eph_rec_t *r4 = eph_tx_seen(&t, now + 2, k4, 8, 7);
    CHECK(r4 != NULL, "newer message record");
    CHECK_EQ(t.st.released[EPH_REL_NEWER], 1, "newer release");
  }
  eph_leave(&t, now + 3);
  CHECK_EQ(eph_live(&t), 0, "leave frees everything");
  CHECK(conserved(&t), "conserved after leave");

  /* RX: linger after success, idle, max */
  eph_init(&t);
  k = K(9, 0x0101, 1);
  r = eph_rx_seen(&t, now, k, 8, 0);
  CHECK(r != NULL && r->role == EPH_ROLE_RX, "rx record");
  CHECK(eph_rx_seen(&t, now + 1, k, 8, 1) == r, "same rx record");
  {
    uint16_t cn[EPH_L];
    eph_mask_t rx;
    CHECK_EQ(eph_cells_wanted(&t, 4, cn, &rx), EPH_R, "rx cells");
    CHECK(rx == eph_rx_set(4), "R_self");
  }
  eph_end(&t, now + 10, k, EPH_REL_SUCCESS);
  CHECK_EQ(r->state, EPH_ST_LINGER, "linger");
  eph_tick(&t, now + 10 + EPH_LINGER_MS - 1, queued_cb, flush_cb);
  CHECK_EQ(r->state, EPH_ST_LINGER, "still lingering");
  eph_tick(&t, now + 10 + EPH_LINGER_MS, queued_cb, flush_cb);
  CHECK_EQ(r->state, EPH_ST_FREE, "linger ends");
  r = eph_rx_seen(&t, now, K(9, 0x0101, 2), 8, 0);
  eph_tick(&t, now + EPH_IDLE_MS, queued_cb, flush_cb);
  CHECK_EQ(r->state, EPH_ST_FREE, "rx idle");
  CHECK_EQ(t.st.released[EPH_REL_IDLE], 1, "idle counted");
  r = eph_tx_seen(&t, now, K(9, 0x0101, 3), 8, 2);
  for(uint32_t s = 1000; s <= EPH_MAX_MS; s += 1000) {
    r->t_last = now + s; /* keep it busy */
    eph_tick(&t, now + s, queued_cb, flush_cb);
  }
  CHECK_EQ(t.st.released[EPH_REL_MAX], 1, "max lifetime");
  eph_leave(&t, now);

  /* full table */
  eph_init(&t);
  for(uint16_t i = 0; i < EPH_N_RES; i++) {
    CHECK(eph_rx_seen(&t, now, K(10 + i, 1, 1), 8, 0) != NULL, "fill");
  }
  CHECK(eph_rx_seen(&t, now, K(99, 1, 1), 8, 0) == NULL, "table full");
  CHECK_EQ(t.st.res_full, 1, "res_full counted");
  eph_leave(&t, now);
  CHECK(conserved(&t), "conserved");
}

/* ------------------------------------------------------------------ */
/* Randomized sequences against a mock schedule and queue.              */
/* ------------------------------------------------------------------ */
#define SELF 6u
static eph_table_t ft;
static unsigned long hook_n;
static void hook_count(const eph_rec_t *r, uint32_t now) {
  (void)now;
  hook_n += r->state == EPH_ST_ACTIVE; /* called before the state changes */
}
static unsigned fq[300];      /* ephemeral-bound frames queued per next hop */
static unsigned fq_flush;
static unsigned fz_queued(uint16_t next) { return fq[next]; }
static void fz_flush(uint16_t next) {
  fq[next] = 0;
  fq_flush++;
}

static int check_state(const char *what, unsigned step) {
  uint16_t cn[EPH_L];
  eph_mask_t rx, tx = 0;
  int bad = 0;
  unsigned cells = eph_cells_wanted(&ft, SELF, cn, &rx);
  static const uint16_t nexts[] = { 2, 3, 11, 23 };
  for(unsigned i = 0; i < EPH_L; i++) {
    if(cn[i] != EPH_NONE) {
      int owner = 0;
      tx |= 1u << i;
      for(unsigned j = 0; j < EPH_N_RES; j++) {
        const eph_rec_t *r = &ft.rec[j];
        owner |= r->state != EPH_ST_FREE && r->role == EPH_ROLE_TX && r->next == cn[i] &&
                 (r->mask & (1u << i));
      }
      bad |= !owner;
    }
  }
  bad |= (rx & tx) != 0;
  bad |= (rx & ~eph_rx_set(SELF)) != 0;
  bad |= ((rx | tx) & (1u << eph_h(SELF))) != 0;
  bad |= cells != eph_popcount(rx) + eph_popcount(tx);
  bad |= !conserved(&ft);
  for(unsigned n = 0; n < sizeof(nexts) / sizeof(nexts[0]); n++) {
    if(fq[nexts[n]] > 0) {
      int has = 0;
      for(unsigned i = 0; i < EPH_L; i++) {
        has |= cn[i] == nexts[n];
      }
      if(!has) {
        bad = 1; /* stranded ephemeral-bound frame */
      }
    }
  }
  if(bad) {
    printf("  state violation at step %u (%s)\n", step, what);
  }
  return bad;
}

static void test_fuzz(void) {
  static const uint16_t nexts[] = { 2, 3, 11, 23 };
  /* three outgoing transfers with a current next hop each, two incoming */
  eph_key_t tk[3];
  uint16_t tn[3];
  eph_key_t rk[2];
  unsigned seed = 0xC0FFEEu, violations = 0, bound = 0, steps = 200000;
  uint32_t now = 0;
  uint16_t dg = 0;
  int last = 0;
  eph_set_end_hook(hook_count);
  hook_n = 0;
  for(unsigned i = 0; i < 3; i++) {
    tk[i] = K((uint16_t)(1 + i), (uint16_t)(0x100 + i), 1);
    tn[i] = nexts[i];
  }
  for(unsigned i = 0; i < 2; i++) {
    rk[i] = K((uint16_t)(40 + i), (uint16_t)(0x200 + i), 1);
  }
  eph_init(&ft);
  memset(fq, 0, sizeof(fq));
  for(unsigned step = 0; step < steps; step++) {
    unsigned ev = xs32(&seed) % 100;
    unsigned ti = xs32(&seed) % 3;
    eph_key_t k = tk[ti];
    uint16_t next = tn[ti];
    const char *what = "?";
    if(ev < 35) {
      /* send one datagram of transfer ti (2 or 3 frames) */
      eph_rec_t *r = eph_tx_seen(&ft, now, k, 8, next);
      what = "send";
      if(r != NULL) {
        if(!r->mask_set) {
          eph_mask_t ex = (1u << 1) | (1u << 9); /* Orchestra unicast offsets */
          eph_mask_t own = eph_tx_mask_to(&ft, next);
          uint16_t cn[EPH_L];
          eph_mask_t rx;
          (void)eph_cells_wanted(&ft, SELF, cn, &rx);
          eph_set_mask(&ft, r, own ? own
                                   : eph_tx_cand(SELF, next,
                                                 ex | rx | eph_tx_mask_others(&ft, next)));
        }
        dg++;
        last = (xs32(&seed) % 6) == 0;
        for(unsigned f = 0; f < 2u + (ti & 1u); f++) {
          eph_frame_queued(r, now, dg, last);
          if(eph_bind(&ft, now, k, next)) {
            fq[next]++;
            bound++;
          }
        }
      }
    } else if(ev < 65) {
      /* MAC outcome of one frame to next (90 % ACKed) */
      int ok = (xs32(&seed) % 10) < 9;
      int in_eph = fq[next] > 0 && (xs32(&seed) % 4) != 0;
      what = "done";
      if(in_eph) {
        fq[next]--;
      }
      {
        const eph_rec_t *cr = eph_tx_rec(&ft, k);
        eph_frame_done(&ft, now, k, next, ok, in_eph, cr != NULL ? cr->gen : 0);
      }
    } else if(ev < 72) {
      what = "rx";
      (void)eph_rx_seen(&ft, now, rk[xs32(&seed) & 1u], 8, (uint8_t)(xs32(&seed) % 8));
    } else if(ev < 74) {
      /* transfer ends; its next message starts later */
      what = "end";
      eph_end(&ft, now, k, (uint8_t)((xs32(&seed) % 3) == 0 ? EPH_REL_FAILED : EPH_REL_SUCCESS));
      tk[ti].msg = (uint8_t)(tk[ti].msg % 13u + 1u);
    } else if(ev < 75) {
      what = "rx-end";
      eph_end(&ft, now, rk[xs32(&seed) & 1u], EPH_REL_SUCCESS);
      rk[xs32(&seed) & 1u].msg = (uint8_t)(rk[0].msg % 13u + 1u);
    } else if(ev < 76) {
      /* parent switch: transfer ti moves to another next hop */
      what = "path";
      tn[ti] = nexts[xs32(&seed) % 4];
      if(xs32(&seed) & 1u) {
        eph_path_change(&ft, now, next);
      }
    } else if(ev == 76 && (xs32(&seed) % 200) == 0) {
      what = "leave";
      eph_leave(&ft, now);
      memset(fq, 0, sizeof(fq)); /* TSCH flushes its queues on leave */
    } else {
      what = "tick";
      now += xs32(&seed) % 400u;
      eph_tick(&ft, now, fz_queued, fz_flush);
    }
    violations += (unsigned)check_state(what, step);
    if(violations > 5) {
      break;
    }
  }
  CHECK_EQ(violations, 0, "state violations in randomized sequences");
  CHECK(bound > 1000, "ephemeral binding exercised (%u frames)", bound);
  CHECK(ft.st.confirms > 100 && ft.st.unconfirms > 10, "confirm %lu / unconfirm %lu",
        (unsigned long)ft.st.confirms, (unsigned long)ft.st.unconfirms);
  CHECK(ft.st.drain_done > 100, "drains %lu", (unsigned long)ft.st.drain_done);
  CHECK(ft.st.drain_flush > 0, "flushes %lu", (unsigned long)ft.st.drain_flush);
  /* end of run: everything expires; no record and no cell remain */
  for(unsigned i = 0; i < 4; i++) {
    fq[nexts[i]] = 0; /* queues drain */
  }
  now += EPH_MAX_MS + EPH_IDLE_MS;
  eph_tick(&ft, now, fz_queued, fz_flush);
  now += EPH_DRAIN_MS + EPH_LINGER_MS;
  eph_tick(&ft, now, fz_queued, fz_flush);
  {
    uint16_t cn[EPH_L];
    eph_mask_t rx;
    CHECK_EQ(eph_cells_wanted(&ft, SELF, cn, &rx), 0, "no cell left after expiry");
  }
  CHECK_EQ(eph_live(&ft), 0, "no record left after expiry");
  CHECK(conserved(&ft), "conserved at end");
  {
    unsigned long rel = 0;
    for(unsigned c = 0; c < EPH_REL_CAUSES; c++) {
      rel += ft.st.released[c];
    }
    CHECK(hook_n == rel, "end hook once per release (%lu / %lu)", hook_n, rel);
    CHECK(ft.st.released[EPH_REL_LAST] > 100 && ft.st.released[EPH_REL_PIDLE] > 100,
          "last %lu / pidle %lu releases", (unsigned long)ft.st.released[EPH_REL_LAST],
          (unsigned long)ft.st.released[EPH_REL_PIDLE]);
  }
  eph_set_end_hook(NULL);
  printf("  fuzz: %u steps, %lu tx / %lu rx records, %u bound frames, %lu flushes, "
         "%lu cells_short, %lu res_full\n", steps, (unsigned long)ft.st.installs_tx,
         (unsigned long)ft.st.installs_rx, bound, (unsigned long)ft.st.drain_flush,
         (unsigned long)ft.st.cells_short, (unsigned long)ft.st.res_full);
}

/* ------------------------------------------------------------------ */
/* PQ-Frag metadata interface                                           */
/* ------------------------------------------------------------------ */
static pqf_meta_t mlog[16];
static unsigned mn;
static void meta_cb(const pqf_meta_t *m) {
  if(mn < 16) {
    mlog[mn++] = *m;
  }
}

static void test_meta(void) {
  static uint8_t msg[1000];
  static pqf_tx_t tx;
  static pqf_rx_t rx;
  uint8_t d[PQF_MAX_DGRAM], fb[64];
  size_t n, fbl;
  for(unsigned i = 0; i < sizeof(msg); i++) {
    msg[i] = (uint8_t)(i * 7u);
  }
  pqf_set_meta_hook(meta_cb);
  mn = 0;
  CHECK_EQ(pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 0x4242, 3, msg, sizeof(msg), 150, 6), 0,
           "start");
  CHECK_EQ(mn, 1, "start event");
  CHECK(mlog[0].ev == PQF_META_TX_START && mlog[0].block_cnt == 7 &&
        mlog[0].session_id == 0x4242 && mlog[0].msg_id == 3, "start metadata");
  pqf_rx_init(&rx, PQF_MODE_SELECTIVE);
  while((n = pqf_tx_next(&tx, d, sizeof(d))) > 0) {
    (void)pqf_rx_on_block(&rx, d, n, fb, sizeof(fb), &fbl);
  }
  CHECK_EQ(mn, 2, "rx complete event");
  CHECK(mlog[1].ev == PQF_META_RX_COMPLETE && mlog[1].block_cnt == 7, "rx metadata");
  (void)pqf_tx_on_feedback(&tx, fb, fbl);
  CHECK_EQ(mn, 3, "done event");
  CHECK(mlog[2].ev == PQF_META_TX_DONE, "done metadata");
  pqf_tx_finish(&tx);
  CHECK_EQ(mn, 3, "no second done");
  /* failure after max rounds */
  CHECK_EQ(pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 0x4242, 4, msg, sizeof(msg), 150, 2), 0,
           "start 2");
  while(pqf_tx_next(&tx, d, sizeof(d)) > 0) {
  }
  for(int i = 0; i < 4 && tx.state != PQF_TX_FAILED; i++) {
    (void)pqf_tx_on_timeout(&tx);
    while(pqf_tx_next(&tx, d, sizeof(d)) > 0) {
    }
  }
  CHECK(mn == 5 && mlog[4].ev == PQF_META_TX_FAILED, "failed event (%u events)", mn);
  /* implicit acknowledgement */
  CHECK_EQ(pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 0x4242, 5, msg, sizeof(msg), 150, 6), 0,
           "start 3");
  pqf_tx_finish(&tx);
  CHECK(mn == 7 && mlog[6].ev == PQF_META_TX_DONE, "finish emits done");
  pqf_set_meta_hook(NULL);
  CHECK_EQ(pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 0x4242, 6, msg, sizeof(msg), 150, 6), 0,
           "start without hook");
  CHECK_EQ(mn, 7, "no event without hook");
}

/* ------------------------------------------------------------------ */
/* Section 2.6.7: early release and rotating Tx offsets                 */
/* ------------------------------------------------------------------ */
static unsigned end_n;
static uint8_t end_cause;
static uint16_t end_dgc, end_ndg;
static void end_cb(const eph_rec_t *r, uint32_t now) {
  (void)now;
  end_n++;
  end_cause = r->cause;
  end_dgc = r->dg_conf;
  end_ndg = r->n_dg;
}

static void test_early(void) {
  eph_table_t t;
  eph_rec_t *r;
  uint32_t now = 5000;
  eph_key_t k = K(9, 0x0202, 1);
  eph_init(&t);
  memset(q_val, 0, sizeof(q_val));
  eph_set_end_hook(end_cb);
  end_n = 0;

  /* RX: blocks every 400 ms; the last block ends the record (linger) */
  r = eph_rx_seen(&t, now, k, 6, 0);
  CHECK_EQ(eph_idle_ms(r), EPH_IDLE_MS, "unknown interval: 20 s bound");
  for(uint8_t b = 1; b < 5; b++) {
    CHECK(eph_rx_seen(&t, now + 400u * b, k, 6, b) == r, "same rx record");
  }
  CHECK_EQ(r->gap_ms, 400, "interval estimate");
  CHECK_EQ(eph_idle_ms(r), 3u * 400u < EPH_PIDLE_RX_MIN_MS ? EPH_PIDLE_RX_MIN_MS : 1200u,
           "rx idle threshold");
  (void)eph_rx_seen(&t, now + 2000, k, 6, 5);
  CHECK(r->state == EPH_ST_LINGER && end_n == 1 && end_cause == EPH_REL_LAST,
        "last block ends the rx record");
  CHECK_EQ(t.st.released[EPH_REL_LAST], 1, "last counted");
  eph_tick(&t, now + 2000 + EPH_LINGER_MS, queued_cb, flush_cb);
  CHECK_EQ(eph_live(&t), 0, "linger over");
  /* a last block without a record creates none */
  CHECK(eph_rx_seen(&t, now + 9000, K(9, 0x0202, 2), 6, 5) == NULL, "no record for a last block");
  CHECK_EQ(eph_live(&t), 0, "nothing created");

  /* RX idle after 3 x 1 s */
  k = K(9, 0x0202, 3);
  r = eph_rx_seen(&t, now, k, 8, 0);
  (void)eph_rx_seen(&t, now + 1000, k, 8, 1);
  (void)eph_rx_seen(&t, now + 2000, k, 8, 2);
  CHECK_EQ(eph_idle_ms(r), 3000, "3 x 1000 ms");
  eph_tick(&t, now + 2000 + 2999, queued_cb, flush_cb);
  CHECK_EQ(r->state, EPH_ST_ACTIVE, "not idle yet");
  eph_tick(&t, now + 2000 + 3000, queued_cb, flush_cb);
  CHECK(r->state == EPH_ST_FREE && end_cause == EPH_REL_PIDLE, "early idle release");
  /* long interval: capped by the 20 s bound */
  k = K(9, 0x0202, 4);
  r = eph_rx_seen(&t, now, k, 8, 0);
  (void)eph_rx_seen(&t, now + 15000, k, 8, 1);
  CHECK_EQ(eph_idle_ms(r), EPH_IDLE_MS, "capped at 20 s");
  eph_leave(&t, now);

  /* TX: last block ends the record at the next tick, after its frames */
  eph_init(&t);
  end_n = 0;
  k = K(5, 0x0303, 1);
  r = eph_tx_seen(&t, now, k, 6, 3);
  eph_set_mask(&t, r, eph_tx_cand(5, 3, 0));
  for(uint16_t d = 0; d < 6; d++) {
    for(int f = 0; f < 3; f++) {
      eph_frame_queued(r, now + 300u * d, d, d == 5);
    }
    for(int f = 0; f < 3 && d < 3; f++) {
      eph_frame_done(&t, now + 300u * d + 10u, k, 3, 1, 0, r->gen);
    }
  }
  CHECK(r->confirmed && r->dg_conf == 2, "confirmed in datagram 2 (2F-1 = 5 frames)");
  CHECK_EQ(r->state, EPH_ST_ACTIVE, "active until the tick");
  CHECK_EQ(eph_idle_ms(r), EPH_PIDLE_TX_MIN_MS, "tx: 2 x 300 ms, floor 1 s");
  q_val[3] = 1;
  eph_tick(&t, now + 1600, queued_cb, flush_cb);
  CHECK(r->state == EPH_ST_DRAINING && end_cause == EPH_REL_LAST, "last block drains");
  CHECK(end_dgc == 2 && end_ndg == 6, "hook sees diagnostics");
  {
    eph_rec_t *r2 = eph_tx_seen(&t, now + 1700, k, 6, 3);
    CHECK(r2 != NULL && r2 != r && !r2->confirmed, "retransmission round: new record");
    eph_set_mask(&t, r2, eph_tx_mask_to(&t, 3));
    eph_frame_queued(r2, now + 1700, 0x101, 0);
    eph_tick(&t, now + 1700 + EPH_PIDLE_TX_MIN_MS - 1, queued_cb, flush_cb);
    CHECK_EQ(r2->state, EPH_ST_ACTIVE, "one datagram: 20 s bound");
  }
  q_val[3] = 0;
  eph_leave(&t, now);
  CHECK(conserved(&t), "conserved");
  eph_set_end_hook(NULL);
}

static void test_gen(void) {
  eph_table_t t;
  eph_rec_t *r1, *r2;
  uint32_t now = 100;
  eph_key_t k = K(5, 0x0404, 1);
  uint16_t g1;
  eph_init(&t);
  memset(q_val, 0, sizeof(q_val));
  r1 = eph_tx_seen(&t, now, k, 8, 3);
  eph_set_mask(&t, r1, eph_tx_cand(5, 3, 0));
  for(int f = 0; f < 4; f++) {
    eph_frame_queued(r1, now, 1, 0);
  }
  g1 = r1->gen;
  CHECK(g1 != 0, "generation set");
  eph_end(&t, now + 10, k, EPH_REL_FAILED); /* round ends, frames still queued */
  q_val[3] = 0;
  eph_tick(&t, now + 20, queued_cb, flush_cb);
  r2 = eph_tx_seen(&t, now + 30, k, 8, 3);
  CHECK(r2 != NULL && r2->gen != g1, "new record, new generation");
  eph_set_mask(&t, r2, eph_tx_mask_to(&t, 3) ? eph_tx_mask_to(&t, 3) : eph_tx_cand(5, 3, 0));
  for(int f = 0; f < 4; f++) {
    eph_frame_queued(r2, now + 30, 0x101, 0);
  }
  /* outcomes of the earlier record's frames arrive now: ignored */
  for(int f = 0; f < 10; f++) {
    eph_frame_done(&t, now + 40, k, 3, 1, 0, g1);
  }
  CHECK(!r2->confirmed && r2->ok_run == 0, "earlier frames do not confirm");
  for(int f = 0; f < 7; f++) {
    eph_frame_done(&t, now + 50, k, 3, 1, 0, r2->gen);
  }
  CHECK(r2->confirmed, "own frames confirm (2F-1 = 7)");
  eph_frame_done(&t, now + 60, k, 3, 0, 1, g1);
  CHECK(r2->confirmed, "earlier frame loss does not unconfirm");
  /* NOACK end */
  eph_noack_end(&t, now + 70, 3);
  CHECK(r2->state == EPH_ST_DRAINING && t.st.released[EPH_REL_NOACK] == 1, "noack end drains");
  CHECK(!eph_bind(&t, now + 70 + EPH_GUARD_MS, k, 3), "no binding after noack end");
  eph_leave(&t, now + 80);
  CHECK(conserved(&t), "conserved");
}

static void test_rotation(void) {
  unsigned bad = 0, varied = 0, pairs = 0, repeat = 0, slots = 0;
  for(uint16_t s = 2; s < 40; s++) {
    for(uint16_t x = 1; x < 40; x++) {
      eph_mask_t ex, cand, prev = 0;
      if(x == s) {
        continue;
      }
      ex = ((eph_mask_t)1u << eph_h(x)) | ((eph_mask_t)1u << ((s * 7u) % EPH_L));
      cand = eph_tx_cand(s, x, ex);
      bad |= (cand & ~eph_rx_set(x)) != 0;
      bad |= (cand & (ex | ((eph_mask_t)1u << eph_h(s)))) != 0;
      bad |= (eph_tx_set(s, x, ex) & ~cand) != 0;
      for(uint32_t sfn = 1000; sfn < 1064; sfn++) {
        eph_mask_t a = eph_tx_active(s, x, cand, sfn);
        unsigned want = eph_popcount(cand) < EPH_N ? eph_popcount(cand) : EPH_N;
        bad |= (a & ~cand) != 0 || eph_popcount(a) != want;
        bad |= a != eph_tx_active(s, x, cand, sfn); /* deterministic */
        varied += sfn > 1000 && a != prev;
        if(sfn > 1000 && eph_popcount(cand) > EPH_N) {
          /* how often a given used offset is used again in the next slotframe */
          for(unsigned b = 0; b < EPH_L; b++) {
            if((prev >> b) & 1u) {
              slots++;
              repeat += (a >> b) & 1u;
            }
          }
        }
        prev = a;
      }
      pairs++;
    }
  }
  CHECK_EQ(bad, 0, "rotation subset of candidates, exclusions kept, deterministic");
  CHECK(varied > pairs * 20u, "subset changes across slotframes (%u)", varied);
  CHECK(slots > 0 && repeat * 100u < slots * 70u, "offset reused next slotframe %u of %u", repeat,
        slots);
  printf("  rotation: %u pairs, used offset reused in the next slotframe %.1f %%\n", pairs,
         slots ? 100.0 * repeat / slots : 0.0);
}

int main(void) {
  test_offsets();
  test_pace();
  test_lifecycle();
  test_early();
  test_gen();
  test_rotation();
  test_fuzz();
  test_meta();
  return TEST_SUMMARY("test_ephcell");
}
