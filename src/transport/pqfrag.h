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
  /* statistics */
  uint32_t blocks_sent;
  uint32_t bytes_sent;     /* UDP payload bytes incl. PQ-Frag headers */
  uint32_t feedback_rx;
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
  /* statistics */
  uint32_t blocks_rx;
  uint32_t dup_rx;
  uint32_t feedback_tx;
  uint32_t bytes_tx;       /* feedback bytes */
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
int pqf_tx_on_feedback(pqf_tx_t *tx, const uint8_t *in, size_t len);
int pqf_tx_on_timeout(pqf_tx_t *tx);
uint32_t pqf_tx_timeout_ms(const pqf_tx_t *tx, uint32_t base_ms, uint32_t per_block_ms);

void pqf_rx_init(pqf_rx_t *rx, pqf_mode_t mode);
int pqf_rx_on_block(pqf_rx_t *rx, const uint8_t *in, size_t len,
                    uint8_t *fb, size_t cap, size_t *fb_len);
int pqf_rx_on_gap_timeout(pqf_rx_t *rx, uint8_t *fb, size_t cap, size_t *fb_len);
/* Returns the reassembled message once complete, else NULL. */
const uint8_t *pqf_rx_msg(const pqf_rx_t *rx, uint16_t *len);
/* Forgets the completed message (the caller has consumed it). */
void pqf_rx_release(pqf_rx_t *rx);

/* Peeks the session id / type of any PQ-Frag datagram; returns -1 if malformed. */
int pqf_peek(const uint8_t *in, size_t len, uint8_t *type, uint16_t *session_id, uint8_t *msg_id);

#endif /* PQF_H */
