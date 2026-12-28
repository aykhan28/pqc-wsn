/*
 * Fragmentation-aware ephemeral TSCH cells (Phase 4.7b, Stage 1) -- portable core.
 *
 * Design: docs/ARCHITECTURE.md, Section 2.6. This module has no Contiki-NG
 * dependency: it computes cell offsets and the source pacing interval, and it
 * keeps the per-node table of transfer records (allocation, hop confirmation,
 * release, draining). The Contiki-NG glue (src/node/pqcw-eph.c) installs and
 * removes the TSCH links so that the installed cells always equal the cells
 * implied by the live records (eph_cells_wanted()).
 *
 * Node identifiers are the last byte of the link-layer address, which is
 * Orchestra's ORCHESTRA_LINKADDR_HASH in the Cooja builds; h(id) = id mod
 * EPH_L is the node's Orchestra unicast timeslot.
 *
 * A transfer is one PQ-Frag message: key (src, sid, msg), where src is the
 * node id of the IPv6 source of its DATA datagrams.
 */
#ifndef EPHCELL_H
#define EPHCELL_H

#include <stddef.h>
#include <stdint.h>

#define EPH_L 17u          /* ephemeral slotframe length = Orchestra unicast period */
#define EPH_R 8u           /* Rx cells per receiver (receiver set R_X) */
#define EPH_N 4u           /* max. Tx cells per sender and hop (n_E) */
#define EPH_B_MIN 4u       /* min. block_cnt of an eligible message */
#define EPH_N_RES 4u       /* transfer records per node */
#define EPH_GUARD_MS (2u * EPH_L * 10u) /* 2 ephemeral slotframes */
#define EPH_IDLE_MS 20000u      /* idle upper bound of every record */
/* Early release (Section 2.6.7): idle after K x the measured inter-datagram
   interval (EWMA, 1/4), not below MIN; the sender ends first (K 2 < 3). */
#define EPH_PIDLE_RX_K 3u
#define EPH_PIDLE_TX_K 2u
#define EPH_PIDLE_RX_MIN_MS 1500u
#define EPH_PIDLE_TX_MIN_MS 1000u
#define EPH_DRAIN_MS 5000u
#define EPH_LINGER_MS 2000u
#define EPH_MAX_MS 900000u
#define EPH_BETA_X100 150u /* pacing headroom beta = 1.5 */
#define EPH_NONE 0xffffu

typedef uint32_t eph_mask_t; /* bit i = timeslot offset i (i < EPH_L) */

/* ------------------------------------------------------------------ */
/* Cell offsets                                                         */
/* ------------------------------------------------------------------ */
static inline uint8_t eph_h(uint16_t id) { return (uint8_t)(id % EPH_L); }
unsigned eph_popcount(eph_mask_t m);

/* Receiver set R_X: the first EPH_R offsets of a permutation of
   {0..EPH_L-1} \ {h(X)} seeded with X. Returns the offsets as a mask. */
eph_mask_t eph_rx_set(uint16_t x);

/* Sender S's Tx cells towards X: R_X ordered by a permutation seeded with
   (S, X), the first EPH_N offsets not in `excl` (S's Orchestra unicast
   offsets, S's installed ephemeral Rx set and the Tx cells of S's other next
   hops). h(S) is always excluded. Returns the mask. (Stage 1 selection.) */
eph_mask_t eph_tx_set(uint16_t s, uint16_t x, eph_mask_t excl);
/* Rotating selection (Section 2.6.7): every offset of R_X not in `excl`
   (h(S) always excluded) is a candidate and gets a Tx link ... */
eph_mask_t eph_tx_cand(uint16_t s, uint16_t x, eph_mask_t excl);
/* ... and in ephemeral slotframe `sfn` (= ASN / EPH_L) only the first
   min(EPH_N, |cand|) candidates of a permutation seeded with (S, X, sfn) are
   used. The receiver listens on all of R_X, so it needs no rotation state. */
eph_mask_t eph_tx_active(uint16_t s, uint16_t x, eph_mask_t cand, uint32_t sfn);

/* ------------------------------------------------------------------ */
/* Source pacing                                                        */
/* ------------------------------------------------------------------ */
/* T_pace = ceil(beta * k * L * ETX / (n * (1 - c))) timeslots;
   etx_x128: ETX * 128; c_x1000: lost fraction * 1000 (clipped to 900).
   Returns 0 if n == 0. */
uint32_t eph_pace_slots(uint8_t k, uint16_t etx_x128, uint8_t n, uint16_t c_x1000,
                        uint16_t beta_x100);

/* ------------------------------------------------------------------ */
/* Transfer records                                                     */
/* ------------------------------------------------------------------ */
enum { EPH_ROLE_TX = 1u, EPH_ROLE_RX = 2u };
enum { EPH_ST_FREE = 0, EPH_ST_ACTIVE, EPH_ST_DRAINING, EPH_ST_LINGER };
enum {
  EPH_REL_SUCCESS = 0, EPH_REL_IDLE, EPH_REL_MAX, EPH_REL_PATH, EPH_REL_LEAVE,
  EPH_REL_NEWER, EPH_REL_FAILED,
  EPH_REL_LAST,  /* last block of the message queued (TX) / received (RX) */
  EPH_REL_PIDLE, /* idle for K x the measured inter-datagram interval */
  EPH_REL_NOACK, /* TX: 2 consecutive NOACKs in ephemeral cells (Section 2.6.8) */
  EPH_REL_CAUSES
};

typedef struct {
  uint16_t src;
  uint16_t sid;
  uint8_t msg;
} eph_key_t;

typedef struct {
  uint8_t state;
  uint8_t role;            /* EPH_ROLE_TX or EPH_ROLE_RX */
  eph_key_t key;
  uint16_t next;           /* TX: next hop id */
  eph_mask_t mask;         /* TX: Tx cell offsets */
  uint8_t mask_set;        /* TX: mask computed */
  uint32_t t_start, t_last, t_end; /* t_end: drain / linger deadline */
  uint8_t cause;           /* release cause once not ACTIVE */
  /* TX: hop confirmation */
  uint16_t ok_run;         /* consecutive MAC-acknowledged frames */
  uint8_t fpd;             /* frames per datagram (max. observed) */
  uint8_t cur_cnt;         /* frames of the current datagram queued so far */
  uint16_t cur_dg;         /* id of the current datagram */
  uint8_t confirmed;
  uint32_t t_conf;
  /* early release */
  uint32_t t_dg;           /* start of the last datagram (TX queued / RX received) */
  uint32_t gap_ms;         /* EWMA of the inter-datagram interval, 0 = unknown */
  uint8_t end_pending;     /* TX: last block queued, end at the next tick */
  /* diagnostics (Section 2.6.7) */
  uint16_t n_dg;           /* datagrams queued (TX) / received (RX) */
  uint16_t dg_conf;        /* TX: datagram number at confirmation, 0 = never */
  uint16_t n_bound;        /* TX: frames bound to the ephemeral slotframe (glue) */
  uint16_t gen;            /* TX: record generation, != 0 (Section 2.6.8) */
} eph_rec_t;

typedef struct {
  uint32_t installs_rx, installs_tx;    /* records created */
  uint32_t released[EPH_REL_CAUSES];    /* records that left ACTIVE, by cause */
  uint32_t freed;                       /* records returned to FREE */
  uint32_t res_full;                    /* transfer without a free record */
  uint32_t drain_done, drain_flush;     /* draining ended empty / by flush */
  uint32_t confirms, unconfirms;
  uint32_t cells_short;                 /* TX records with < EPH_N cells */
} eph_stats_t;

typedef struct {
  eph_rec_t rec[EPH_N_RES];
  eph_stats_t st;
  uint16_t gen_next;
} eph_table_t;

void eph_init(eph_table_t *t);
/* Called once per record when it leaves ACTIVE (r->cause set), before it is
   freed or starts draining / lingering; NULL: none. */
void eph_set_end_hook(void (*hook)(const eph_rec_t *r, uint32_t now));

/* Eligible DATA datagram of transfer `k` (block_cnt >= EPH_B_MIN) is being
   sent to next hop `next`. Creates a TX record if none exists; a TX record of
   the same transfer to another next hop drains (EPH_REL_PATH); records of an
   older message of the same (src, sid) are released (EPH_REL_NEWER). Returns
   the record or NULL (table full, counted). A new record has mask_set == 0:
   the caller computes and stores its cells (eph_set_mask). */
eph_rec_t *eph_tx_seen(eph_table_t *t, uint32_t now, eph_key_t k, uint8_t block_cnt,
                       uint16_t next);
void eph_set_mask(eph_table_t *t, eph_rec_t *r, eph_mask_t mask);
/* A frame of datagram `dg` of record r is queued (all frames of a datagram
   are queued before the next datagram); last: the datagram carries the last
   block of the message (the record ends, EPH_REL_LAST, at the next tick,
   after all its frames are queued). */
void eph_frame_queued(eph_rec_t *r, uint32_t now, uint16_t dg, int last);
/* Eligible DATA datagram (block block_idx) of transfer k received (relay or
   destination). The last block ends the RX record (EPH_REL_LAST, linger); a
   last block without a record creates none. */
eph_rec_t *eph_rx_seen(eph_table_t *t, uint32_t now, eph_key_t k, uint8_t block_cnt,
                       uint8_t block_idx);
/* Idle threshold of an ACTIVE record (ms). */
uint32_t eph_idle_ms(const eph_rec_t *r);
/* End of transfer k for every ACTIVE record of it: TX records drain, RX
   records linger (EPH_REL_SUCCESS) or are freed (other causes). Used for a
   PQ-Frag ACK seen (received or forwarded; k.src = DATA source), and for the
   endpoint events of the PQ-Frag metadata interface. */
void eph_end(eph_table_t *t, uint32_t now, eph_key_t k, uint8_t cause);
/* Final MAC outcome of a frame of transfer k to `next`, queued while the TX
   record of generation `gen` was ACTIVE (r->gen at queue time); in_eph: the
   frame was bound to the ephemeral slotframe. Only outcomes of the record's
   own frames count (a frame of an earlier record of the same transfer, e.g.
   of the previous round, is ignored). */
void eph_frame_done(eph_table_t *t, uint32_t now, eph_key_t k, uint16_t next, int ok,
                    int in_eph, uint16_t gen);
/* Two consecutive NOACKs in ephemeral cells to `next`: every ACTIVE TX record
   to `next` ends (EPH_REL_NOACK, draining). */
void eph_noack_end(eph_table_t *t, uint32_t now, uint16_t next);
/* Path change: every ACTIVE TX record to `next` drains (EPH_REL_PATH);
   next == EPH_NONE: all TX records. */
void eph_path_change(eph_table_t *t, uint32_t now, uint16_t next);
/* TSCH leave: every record is freed (EPH_REL_LEAVE). */
void eph_leave(eph_table_t *t, uint32_t now);

/* Should a frame of transfer k to `next` be bound to the ephemeral slotframe? */
int eph_bind(const eph_table_t *t, uint32_t now, eph_key_t k, uint16_t next);
/* The ACTIVE TX record of transfer k, or NULL. */
const eph_rec_t *eph_tx_rec(const eph_table_t *t, eph_key_t k);

/* Periodic processing: idle / max timeouts, linger, draining. queued(next)
   returns the number of ephemeral-bound frames queued to `next`. A draining
   record ends when that number is 0 or another live TX record to `next`
   keeps the cells; when its drain time expires with frames queued,
   flush(next) is called once and the record is freed. */
void eph_tick(eph_table_t *t, uint32_t now, unsigned (*queued)(uint16_t next),
              void (*flush)(uint16_t next));

/* Cells implied by the live records: per timeslot offset, the next hop of a
   Tx cell (cell_next[i]) or EPH_NONE; *rx gets the Rx offsets (R_self if any
   live RX record, minus Tx offsets). Returns the number of cells. */
unsigned eph_cells_wanted(const eph_table_t *t, uint16_t self, uint16_t cell_next[EPH_L],
                          eph_mask_t *rx);
unsigned eph_live(const eph_table_t *t);
/* Union of the Tx masks of live TX records, except those to `next`. */
eph_mask_t eph_tx_mask_others(const eph_table_t *t, uint16_t next);
/* Mask of a live TX record to `next` (first found), 0 if none. */
eph_mask_t eph_tx_mask_to(const eph_table_t *t, uint16_t next);

#endif /* EPHCELL_H */
