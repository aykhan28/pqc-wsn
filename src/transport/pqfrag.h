/*
 * PQ-Frag: UDP-layer block transfer with selective recovery
 * (docs/ARCHITECTURE.md, Section 2.4). Pure, platform-independent engine:
 * the caller owns sockets and timers and feeds events in.
 *
 * Block datagram  : hdr(6) | payload
 * NACK datagram   : hdr(6) | bitmap_len(1) | bitmap (bit i = block i missing)
 * ACK datagram    : hdr(6)
 *
 * hdr: type(4)|flags(4) | session_id(2) | msg_id(4)|round(4) | block_idx | block_cnt
 *
 * Modes
 *   PQF_MODE_RAW        one block per IPv6 datagram of up to 1280 B (standard
 *                       6LoWPAN fragmentation underneath); the receiver only
 *                       ACKs complete messages; the sender retransmits the
 *                       WHOLE message on timeout (systems a, b).
 *   PQF_MODE_SELECTIVE  k-frame blocks; the receiver answers every
 *                       END_OF_ROUND block (and gap timeouts) with a NACK
 *                       bitmap; only missing blocks are retransmitted
 *                       (systems c, d).
 *
 * Determinism: no randomness; the retransmission timeout is
 *   (base + per_block * blocks_in_round) << min(round, 3).
 *
 * Guard (Phase 4.6, pqf_tx_start_guarded / pqf_rx_init_guarded): keyless
 * protection against forged NACKs, corrupted-block injection and replay.
 *   Block datagram : hdr(6, flag GUARD) | anchor(8) | link(8) | len(2) | bp(2) | payload
 *   NACK datagram  : hdr(6, flag GUARD) | echo(4) | bitmap_len(1) | bitmap
 *   ACK datagram   : hdr(6, flag GUARD) | echo(4)
 *  - Content chaining: link_i = h_{i+1}, h_n = 0, and
 *    h_i = SHAKE128("PQF1" | sid | msg_id | cnt | i | len | bp | link_i | payload_i)[0..8);
 *    anchor = h_0. The receiver binds (sid, msg_id, anchor, len, bp) to the
 *    first block it sees and accepts block i only if its hash equals h_i,
 *    known from the anchor (i = 0) or from the verified block i - 1. Blocks
 *    that arrive before their predecessor are stored tentatively and checked
 *    when the predecessor is verified. A forged copy of a block whose
 *    predecessor is verified is dropped on arrival, whatever its arrival
 *    order. An unverified block must be consistent with (hash equal to the
 *    link of) a stored version of its predecessor, if there is one; two
 *    consistent versions of one unverified block are both kept (a pool of
 *    PQF_GUARD_ALT alternatives) until verification picks the genuine one,
 *    so one lost block plus forged look-ahead copies costs one block, not
 *    the rest of the round. A block that fails verification is evicted and
 *    re-requested.
 *  - Session-bound feedback: NACK/ACK echo the first 4 anchor bytes.
 *  - Freshness and rate: a NACK opens a new round only if it answers the
 *    current, completely sent round, and only once per round; further NACKs
 *    of that round are merged while the retransmission runs (so a forged
 *    sparse NACK cannot hide the receiver's request), each block being sent
 *    at most once per round; any other NACK is dropped as stale. Malformed
 *    bitmaps (wrong length, bits beyond block_cnt, empty) are dropped. An
 *    empty NACK is not an ACK.
 *  - Amplification bound: requests are served in full while the
 *    retransmitted bytes stay within PQF_GUARD_RETX_FACTOR x the first-round
 *    bytes; beyond that, at most ceil(block_cnt / 4) blocks per round, blocks
 *    named by every NACK of the round first, round-robin. Whatever the number
 *    of forged NACKs, a round never retransmits more than one message.
 *  - Replay: blocks of the completed message are only re-ACKed; while a
 *    message is being received, blocks of another message are dropped until
 *    PQF_GUARD_SWITCH_BLOCKS consecutive blocks of one other message arrive
 *    without progress (genuine restart of the peer).
 * The scheme is keyless: it stops blind (off-path) injection, replay and
 * order-independent corruption, and bounds the cost an on-path injector can
 * impose; a forwarder that drops or reorders packets is out of scope.
 */
#ifndef PQF_H
#define PQF_H

#include <stddef.h>
#include <stdint.h>

#define PQF_HDR_LEN 6u
#define PQF_MAX_MSG 4096u
#define PQF_MAX_BLOCKS 255u
#define PQF_BITMAP_BYTES 32u
/* RAW datagram: UDP payload such that the IPv6 packet stays within the
   1280-byte IPv6 minimum MTU after RPL inserts its extension headers: the
   8-byte hop-by-hop RPI upwards and, downwards from the non-storing root, a
   source routing header of 8 + (hops - 1) * (16 - CmprI) bytes padded to 8.
   The Phase 4 default of 1200 B assumed an SRH of at most 32 B, which holds
   only up to 4 hops: at 5 hops the SRH is 40 B (CmprI = 9), the packet would
   be 1288 B and RPL-Lite drops every full downward datagram (Phase 4.5
   root-cause analysis, docs/RESULTS.md). PQF_CONF_RAW_MAX_DGRAM = 1152
   (PQCW_RAW_DGRAM in src/node/Makefile) fits up to 10 hops. The default is
   kept at 1200 B so that the Phase 4 firmware remains reproducible. */
#ifdef PQF_CONF_RAW_MAX_DGRAM
#define PQF_RAW_MAX_DGRAM PQF_CONF_RAW_MAX_DGRAM
#else
#define PQF_RAW_MAX_DGRAM 1200u
#endif
#define PQF_MAX_DGRAM PQF_RAW_MAX_DGRAM

enum { PQF_T_DATA = 1, PQF_T_NACK = 2, PQF_T_ACK = 3 };
#define PQF_F_END_OF_ROUND 0x01u
#define PQF_F_GUARD 0x02u

#define PQF_GUARD_TAG 8u
#define PQF_GUARD_EXT (2u * PQF_GUARD_TAG + 4u) /* anchor, link, len, bp */
#define PQF_GUARD_ECHO 4u
#ifdef PQF_CONF_GUARD_MAX_BLOCKS
#define PQF_GUARD_MAX_BLOCKS PQF_CONF_GUARD_MAX_BLOCKS
#else
#define PQF_GUARD_MAX_BLOCKS 96u
#endif
#ifdef PQF_CONF_GUARD_RETX_FACTOR
#define PQF_GUARD_RETX_FACTOR PQF_CONF_GUARD_RETX_FACTOR
#else
#define PQF_GUARD_RETX_FACTOR 2u
#endif
#define PQF_GUARD_SWITCH_BLOCKS 4u
/* Receiver pool of alternative versions of unverified blocks. */
#ifdef PQF_CONF_GUARD_ALT
#define PQF_GUARD_ALT PQF_CONF_GUARD_ALT
#else
#define PQF_GUARD_ALT 4u
#endif
#ifdef PQF_CONF_GUARD_ALT_PAYLOAD
#define PQF_GUARD_ALT_PAYLOAD PQF_CONF_GUARD_ALT_PAYLOAD
#else
#define PQF_GUARD_ALT_PAYLOAD 384u
#endif

typedef enum { PQF_MODE_RAW = 0, PQF_MODE_SELECTIVE = 1 } pqf_mode_t;

typedef enum {
  PQF_TX_IDLE = 0,
  PQF_TX_SENDING,
  PQF_TX_WAIT_FB,
  PQF_TX_DONE,
  PQF_TX_FAILED
} pqf_tx_state_t;

/* Event results. */
enum {
  PQF_EV_NONE = 0,
  PQF_EV_RESEND = 1,   /* tx: pending blocks set, call pqf_tx_next() again */
  PQF_EV_DONE = 2,     /* tx: message acknowledged */
  PQF_EV_FAILED = 3,   /* tx: max rounds exceeded */
  PQF_EV_IGNORED = 4,  /* stale or foreign datagram */
  PQF_EV_FEEDBACK = 5, /* rx: feedback datagram produced */
  PQF_EV_COMPLETE = 6, /* rx: message complete (ACK produced) */
  PQF_EV_ERROR = -1
};

typedef struct {
  pqf_mode_t mode;
  pqf_tx_state_t state;
  uint16_t session_id;
  uint8_t msg_id;
  uint8_t round;
  uint8_t max_rounds;
  uint8_t block_cnt;
  uint16_t block_payload;
  uint16_t len;
  const uint8_t *msg;
  uint8_t pending[PQF_BITMAP_BYTES];
  uint16_t next;
  uint16_t round_blocks;   /* blocks sent in the current round */
  /* guard */
  uint8_t guard;
  uint8_t fb_round;        /* round whose NACK was accepted (0xFF: none) */
  uint8_t clip_next;       /* round-robin cursor of clipped NACKs */
  uint16_t round_sched;    /* blocks scheduled in the current round */
  uint8_t req[PQF_BITMAP_BYTES];     /* union of this round's NACKs */
  uint8_t req_and[PQF_BITMAP_BYTES]; /* intersection of this round's NACKs */
  uint8_t sched[PQF_BITMAP_BYTES];   /* blocks scheduled this round */
  uint32_t first_bytes;    /* bytes sent in round 0 */
  uint8_t anchor[PQF_GUARD_TAG];
  uint8_t link[PQF_GUARD_MAX_BLOCKS][PQF_GUARD_TAG];
  /* statistics */
  uint32_t blocks_sent;
  uint32_t bytes_sent;     /* UDP payload bytes incl. PQ-Frag headers */
  uint32_t feedback_rx;
  uint32_t fb_drop_auth;   /* guard: bad echo or malformed feedback */
  uint32_t fb_drop_replay; /* guard: stale, early or second NACK of a round */
  uint32_t fb_clipped;     /* guard: NACKs clipped by the amplification bound */
  uint32_t fb_merged;      /* guard: further NACKs merged into a running round */
} pqf_tx_t;

typedef enum { PQF_RX_IDLE = 0, PQF_RX_RECEIVING, PQF_RX_COMPLETE } pqf_rx_state_t;

typedef struct {
  pqf_mode_t mode;
  pqf_rx_state_t state;
  uint16_t session_id;
  uint8_t msg_id;
  uint8_t round;
  uint8_t block_cnt;
  uint16_t block_payload;  /* 0 until a non-last block is seen */
  uint16_t have_n;
  uint8_t have[PQF_BITMAP_BYTES];
  uint16_t last_len;
  uint16_t len;
  uint8_t buf[PQF_MAX_MSG];
  uint8_t last_buf[PQF_MAX_DGRAM];
  /* previously completed message, re-ACKed on duplicates */
  int prev_valid;
  uint16_t prev_session_id;
  uint8_t prev_msg_id;
  /* guard */
  uint8_t guard;
  uint8_t anchor[PQF_GUARD_TAG];
  uint8_t prev_anchor[PQF_GUARD_TAG];
  uint8_t verified[PQF_BITMAP_BYTES];
  uint16_t verified_n;
  uint8_t link[PQF_GUARD_MAX_BLOCKS][PQF_GUARD_TAG];
  uint16_t alt_session_id; /* other message seen while receiving */
  uint8_t alt_msg_id;
  uint8_t alt_anchor[PQF_GUARD_TAG];
  uint8_t alt_count;
  uint8_t pool_idx[PQF_GUARD_ALT]; /* block index of each alternative, 0xFF: free */
  uint16_t pool_len[PQF_GUARD_ALT];
  uint8_t pool_link[PQF_GUARD_ALT][PQF_GUARD_TAG];
  uint8_t pool_buf[PQF_GUARD_ALT][PQF_GUARD_ALT_PAYLOAD];
  /* statistics */
  uint32_t blocks_rx;
  uint32_t dup_rx;
  uint32_t feedback_tx;
  uint32_t bytes_tx;       /* feedback bytes */
  uint32_t drop_forged;    /* guard: hash mismatch or malformed block */
  uint32_t drop_foreign;   /* guard: block of another message while receiving */
  uint32_t evicted;        /* guard: tentative block failed verification */
  uint32_t conflicts;      /* guard: two versions of an unverified block */
  uint32_t pooled;         /* guard: alternative versions kept in the pool */
  uint32_t inconsistent;   /* guard: unverified block inconsistent with every
                              stored version of its predecessor (dropped) */
} pqf_rx_t;

/* Largest block payload that 6LoWPAN fragments into exactly k frames, given
   the per-frame 6LoWPAN payload `avail` and compressed IPv6+UDP header size
   `hc` (mirrors Contiki-NG sicslowpan.c). k = 0 selects RAW (1280-byte IPv6). */
uint16_t pqf_block_payload(uint8_t k, uint16_t avail, uint16_t hc);

int pqf_tx_start(pqf_tx_t *tx, pqf_mode_t mode, uint16_t session_id, uint8_t msg_id,
                 const uint8_t *msg, uint16_t len, uint16_t block_payload, uint8_t max_rounds);
/* Writes the next pending block datagram; returns its length, or 0 when the
   round is finished (state becomes PQF_TX_WAIT_FB). */
size_t pqf_tx_next(pqf_tx_t *tx, uint8_t *out, size_t cap);
/* Guarded variant: block_payload must leave room for PQF_GUARD_EXT, and the
   message may have at most PQF_GUARD_MAX_BLOCKS blocks. */
int pqf_tx_start_guarded(pqf_tx_t *tx, pqf_mode_t mode, uint16_t session_id, uint8_t msg_id,
                         const uint8_t *msg, uint16_t len, uint16_t block_payload,
                         uint8_t max_rounds);
int pqf_tx_on_feedback(pqf_tx_t *tx, const uint8_t *in, size_t len);
int pqf_tx_on_timeout(pqf_tx_t *tx);
uint32_t pqf_tx_timeout_ms(const pqf_tx_t *tx, uint32_t base_ms, uint32_t per_block_ms);

void pqf_rx_init(pqf_rx_t *rx, pqf_mode_t mode);
void pqf_rx_init_guarded(pqf_rx_t *rx, pqf_mode_t mode);
int pqf_rx_on_block(pqf_rx_t *rx, const uint8_t *in, size_t len,
                    uint8_t *fb, size_t cap, size_t *fb_len);
int pqf_rx_on_gap_timeout(pqf_rx_t *rx, uint8_t *fb, size_t cap, size_t *fb_len);
/* Returns the reassembled message once complete, else NULL. */
const uint8_t *pqf_rx_msg(const pqf_rx_t *rx, uint16_t *len);
/* Forgets the completed message (the caller has consumed it). */
void pqf_rx_release(pqf_rx_t *rx);

/* Metadata interface (Phase 4.7b, docs/ARCHITECTURE.md Section 2.6.2): the
   engine reports transfer events, including the block count, to an optional
   hook (one per program; NULL: none). PQ-Frag knows nothing else about the
   MAC layer. TX_START: pqf_tx_start*() succeeded; TX_DONE / TX_FAILED: the
   sender's state became DONE / FAILED (feedback, timeout or pqf_tx_finish());
   RX_COMPLETE: the receiver completed the message. */
enum {
  PQF_META_TX_START = 1, PQF_META_TX_DONE = 2, PQF_META_TX_FAILED = 3, PQF_META_RX_COMPLETE = 4
};
typedef struct {
  uint8_t ev;
  uint16_t session_id;
  uint8_t msg_id;
  uint8_t block_cnt;
  uint16_t block_payload;
} pqf_meta_t;
typedef void (*pqf_meta_fn_t)(const pqf_meta_t *m);
void pqf_set_meta_hook(pqf_meta_fn_t fn);
/* Ends a running transfer as DONE on an implicit acknowledgement by the
   caller (e.g. the peer's next handshake message). */
void pqf_tx_finish(pqf_tx_t *tx);

/* Peeks the session id / type of any PQ-Frag datagram; returns -1 if malformed. */
int pqf_peek(const uint8_t *in, size_t len, uint8_t *type, uint16_t *session_id, uint8_t *msg_id);

#endif /* PQF_H */
