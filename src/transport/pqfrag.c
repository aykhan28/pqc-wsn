#include "pqfrag.h"

#include <string.h>

#include "fips202.h"

#define FRAG1_HDR 4u
#define FRAGN_HDR 5u
#define UDP_HDR 8u

static int bit_get(const uint8_t *bm, unsigned i) { return (bm[i >> 3] >> (i & 7)) & 1; }
static void bit_set(uint8_t *bm, unsigned i) { bm[i >> 3] |= (uint8_t)(1u << (i & 7)); }
static void bit_clr(uint8_t *bm, unsigned i) { bm[i >> 3] &= (uint8_t)~(1u << (i & 7)); }

static void put16(uint8_t *o, uint16_t v) {
  o[0] = (uint8_t)(v >> 8);
  o[1] = (uint8_t)v;
}
static uint16_t get16(const uint8_t *i) { return (uint16_t)((i[0] << 8) | i[1]); }

/* Guard: h_i = SHAKE128("PQF1" | sid | msg_id | cnt | i | len | bp | link_i | payload_i). */
static void g_hash(uint8_t out[PQF_GUARD_TAG], uint16_t sid, uint8_t msg_id, uint8_t cnt,
                   uint8_t idx, uint16_t len, uint16_t bp, const uint8_t *link,
                   const uint8_t *payload, uint16_t plen) {
  static const uint8_t dom[4] = { 'P', 'Q', 'F', '1' };
  uint8_t d[9];
  shake128incctx c;
  d[0] = (uint8_t)(sid >> 8);
  d[1] = (uint8_t)sid;
  d[2] = msg_id;
  d[3] = cnt;
  d[4] = idx;
  put16(d + 5, len);
  put16(d + 7, bp);
  shake128_inc_init(&c);
  shake128_inc_absorb(&c, dom, sizeof(dom));
  shake128_inc_absorb(&c, d, sizeof(d));
  shake128_inc_absorb(&c, link, PQF_GUARD_TAG);
  shake128_inc_absorb(&c, payload, plen);
  shake128_inc_finalize(&c);
  shake128_inc_squeeze(out, PQF_GUARD_TAG, &c);
  shake128_inc_ctx_release(&c);
}

static void hdr_write(uint8_t *o, uint8_t type, uint8_t flags, uint16_t sid, uint8_t msg_id,
                      uint8_t round, uint8_t idx, uint8_t cnt) {
  o[0] = (uint8_t)((type << 4) | (flags & 0x0F));
  o[1] = (uint8_t)(sid >> 8);
  o[2] = (uint8_t)sid;
  o[3] = (uint8_t)(((msg_id & 0x0F) << 4) | (round & 0x0F));
  o[4] = idx;
  o[5] = cnt;
}

int pqf_peek(const uint8_t *in, size_t len, uint8_t *type, uint16_t *session_id, uint8_t *msg_id) {
  if(len < PQF_HDR_LEN) {
    return -1;
  }
  *type = in[0] >> 4;
  *session_id = (uint16_t)((in[1] << 8) | in[2]);
  *msg_id = in[3] >> 4;
  return (*type >= PQF_T_DATA && *type <= PQF_T_ACK) ? 0 : -1;
}

/* Metadata interface: transfer events for a MAC-layer scheduler. */
static pqf_meta_fn_t meta_fn;

void pqf_set_meta_hook(pqf_meta_fn_t fn) {
  meta_fn = fn;
}

static void meta_emit(uint8_t ev, uint16_t sid, uint8_t msg_id, uint8_t block_cnt,
                      uint16_t block_payload) {
  if(meta_fn != NULL) {
    pqf_meta_t m;
    m.ev = ev;
    m.session_id = sid;
    m.msg_id = msg_id;
    m.block_cnt = block_cnt;
    m.block_payload = block_payload;
    meta_fn(&m);
  }
}

static void meta_tx_end(const pqf_tx_t *tx, pqf_tx_state_t before) {
  if(before != tx->state && (tx->state == PQF_TX_DONE || tx->state == PQF_TX_FAILED)) {
    meta_emit(tx->state == PQF_TX_DONE ? PQF_META_TX_DONE : PQF_META_TX_FAILED,
              tx->session_id, tx->msg_id, tx->block_cnt, tx->block_payload);
  }
}

uint16_t pqf_block_payload(uint8_t k, uint16_t avail, uint16_t hc) {
  int32_t p;
  if(k == 0) {
    return PQF_RAW_MAX_DGRAM - PQF_HDR_LEN;
  }
  if(k == 1) {
    p = (int32_t)avail - (int32_t)hc - (int32_t)PQF_HDR_LEN;
  } else {
    /* IPv6 payload (UDP header + datagram) fitting in k fragments. */
    int32_t frag1 = ((int32_t)avail - (int32_t)hc - (int32_t)FRAG1_HDR) & ~7;
    int32_t fragn = ((int32_t)avail - (int32_t)FRAGN_HDR) & ~7;
    int32_t last = (int32_t)avail - (int32_t)FRAGN_HDR;
    p = frag1 + (int32_t)(k - 2) * fragn + last - (int32_t)UDP_HDR - (int32_t)PQF_HDR_LEN;
  }
  if(p < 8) {
    p = 8;
  }
  if(p > (int32_t)(PQF_MAX_DGRAM - PQF_HDR_LEN)) {
    p = PQF_MAX_DGRAM - PQF_HDR_LEN;
  }
  return (uint16_t)p;
}

/* ------------------------------------------------------------------ */
/* Sender                                                               */
/* ------------------------------------------------------------------ */

static void set_all_pending(pqf_tx_t *tx) {
  memset(tx->pending, 0, sizeof(tx->pending));
  for(unsigned i = 0; i < tx->block_cnt; i++) {
    bit_set(tx->pending, i);
  }
}

static int tx_start_impl(pqf_tx_t *tx, pqf_mode_t mode, uint16_t session_id, uint8_t msg_id,
                         const uint8_t *msg, uint16_t len, uint16_t block_payload,
                         uint8_t max_rounds) {
  uint32_t cnt;
  memset(tx, 0, sizeof(*tx));
  if(len == 0 || block_payload == 0 || len > PQF_MAX_MSG ||
     block_payload > PQF_MAX_DGRAM - PQF_HDR_LEN || max_rounds == 0 || max_rounds > 15) {
    return -1;
  }
  cnt = ((uint32_t)len + block_payload - 1) / block_payload;
  if(cnt > PQF_MAX_BLOCKS) {
    return -1;
  }
  tx->mode = mode;
  tx->session_id = session_id;
  tx->msg_id = msg_id & 0x0F;
  tx->msg = msg;
  tx->len = len;
  tx->block_payload = block_payload;
  tx->block_cnt = (uint8_t)cnt;
  tx->max_rounds = max_rounds;
  tx->state = PQF_TX_SENDING;
  set_all_pending(tx);
  return 0;
}

int pqf_tx_start(pqf_tx_t *tx, pqf_mode_t mode, uint16_t session_id, uint8_t msg_id,
                 const uint8_t *msg, uint16_t len, uint16_t block_payload, uint8_t max_rounds) {
  int r = tx_start_impl(tx, mode, session_id, msg_id, msg, len, block_payload, max_rounds);
  if(r == 0) {
    meta_emit(PQF_META_TX_START, tx->session_id, tx->msg_id, tx->block_cnt, tx->block_payload);
  }
  return r;
}

static uint16_t block_len(uint16_t len, uint16_t bp, uint8_t cnt, unsigned i) {
  return (uint16_t)((i + 1u < cnt) ? bp : (uint16_t)(len - (uint32_t)(cnt - 1u) * bp));
}

int pqf_tx_start_guarded(pqf_tx_t *tx, pqf_mode_t mode, uint16_t session_id, uint8_t msg_id,
                         const uint8_t *msg, uint16_t len, uint16_t block_payload,
                         uint8_t max_rounds) {
  uint8_t next[PQF_GUARD_TAG];
  if(block_payload > PQF_MAX_DGRAM - PQF_HDR_LEN - PQF_GUARD_EXT ||
     tx_start_impl(tx, mode, session_id, msg_id, msg, len, block_payload, max_rounds) != 0) {
    memset(tx, 0, sizeof(*tx));
    return -1;
  }
  if(tx->block_cnt > PQF_GUARD_MAX_BLOCKS) {
    memset(tx, 0, sizeof(*tx));
    return -1;
  }
  tx->guard = 1;
  tx->fb_round = 0xFF;
  /* Content chain, last block first. */
  memset(next, 0, sizeof(next));
  for(int i = (int)tx->block_cnt - 1; i >= 0; i--) {
    memcpy(tx->link[i], next, PQF_GUARD_TAG);
    g_hash(next, tx->session_id, tx->msg_id, tx->block_cnt, (uint8_t)i, len, block_payload,
           tx->link[i], msg + (uint32_t)i * block_payload,
           block_len(len, block_payload, tx->block_cnt, (unsigned)i));
  }
  memcpy(tx->anchor, next, PQF_GUARD_TAG);
  meta_emit(PQF_META_TX_START, tx->session_id, tx->msg_id, tx->block_cnt, tx->block_payload);
  return 0;
}

static int last_pending_index(const pqf_tx_t *tx) {
  for(int i = (int)tx->block_cnt - 1; i >= 0; i--) {
    if(bit_get(tx->pending, (unsigned)i)) {
      return i;
    }
  }
  return -1;
}

size_t pqf_tx_next(pqf_tx_t *tx, uint8_t *out, size_t cap) {
  int last;
  if(tx->state != PQF_TX_SENDING) {
    return 0;
  }
  last = last_pending_index(tx);
  while(tx->next < tx->block_cnt && !bit_get(tx->pending, tx->next)) {
    tx->next++;
  }
  if(tx->next >= tx->block_cnt || last < 0) {
    tx->state = PQF_TX_WAIT_FB;
    return 0;
  }
  {
    unsigned i = tx->next;
    uint32_t off = (uint32_t)i * tx->block_payload;
    uint16_t plen = (uint16_t)((tx->len - off) < tx->block_payload ? (tx->len - off)
                                                                   : tx->block_payload);
    uint8_t flags = ((int)i == last) ? PQF_F_END_OF_ROUND : 0;
    uint16_t ext = tx->guard ? PQF_GUARD_EXT : 0;
    if(cap < (size_t)PQF_HDR_LEN + ext + plen) {
      return 0;
    }
    if(tx->guard) {
      flags |= PQF_F_GUARD;
    }
    hdr_write(out, PQF_T_DATA, flags, tx->session_id, tx->msg_id, tx->round, (uint8_t)i,
              tx->block_cnt);
    if(tx->guard) {
      memcpy(out + PQF_HDR_LEN, tx->anchor, PQF_GUARD_TAG);
      memcpy(out + PQF_HDR_LEN + PQF_GUARD_TAG, tx->link[i], PQF_GUARD_TAG);
      put16(out + PQF_HDR_LEN + 2 * PQF_GUARD_TAG, tx->len);
      put16(out + PQF_HDR_LEN + 2 * PQF_GUARD_TAG + 2, tx->block_payload);
    }
    memcpy(out + PQF_HDR_LEN + ext, tx->msg + off, plen);
    bit_clr(tx->pending, i);
    tx->next++;
    tx->round_blocks++;
    tx->blocks_sent++;
    tx->bytes_sent += PQF_HDR_LEN + ext + plen;
    if(tx->round == 0) {
      tx->first_bytes += PQF_HDR_LEN + ext + plen;
    }
    return PQF_HDR_LEN + ext + plen;
  }
}

static int new_round(pqf_tx_t *tx) {
  tx->round++;
  if(tx->round > tx->max_rounds) {
    tx->state = PQF_TX_FAILED;
    return PQF_EV_FAILED;
  }
  tx->next = 0;
  tx->round_blocks = 0;
  tx->state = PQF_TX_SENDING;
  return PQF_EV_RESEND;
}

/* Guard: NACK/ACK processing (see pqfrag.h). */
/* Adds requested blocks to the current round's schedule: everything while
   the retransmission budget lasts; beyond it at most ceil(cnt / 4) blocks per
   round, blocks requested by every NACK of the round first, then the rest,
   each round-robin; scheduled but untransmitted blocks outside the latest
   intersection give their slot back. Each block is sent at most once per
   round. */
static void g_schedule(pqf_tx_t *tx) {
  uint32_t budget = (uint32_t)PQF_GUARD_RETX_FACTOR * tx->first_bytes;
  uint32_t spent = tx->bytes_sent - tx->first_bytes;
  unsigned clip = (tx->block_cnt + 3u) / 4u, pass, scanned, i;
  for(i = 0; i < tx->block_cnt; i++) {
    if(bit_get(tx->req, i) && !bit_get(tx->sched, i)) {
      spent += PQF_HDR_LEN + PQF_GUARD_EXT + block_len(tx->len, tx->block_payload,
                                                       tx->block_cnt, i);
    }
  }
  if(spent <= budget) {
    for(i = 0; i < tx->block_cnt; i++) {
      if(bit_get(tx->req, i) && !bit_get(tx->sched, i)) {
        bit_set(tx->sched, i);
        bit_set(tx->pending, i);
        tx->round_sched++;
      }
    }
    if(tx->next > 0) {
      tx->next = 0; /* pick up merged blocks below the cursor */
    }
    return;
  }
  tx->fb_clipped++;
  /* Quota slots not yet transmitted are re-assigned to the latest
     intersection (the genuine NACK usually arrives after forged ones). */
  for(i = 0; i < tx->block_cnt; i++) {
    if(bit_get(tx->sched, i) && bit_get(tx->pending, i) && !bit_get(tx->req_and, i)) {
      bit_clr(tx->sched, i);
      bit_clr(tx->pending, i);
      tx->round_sched--;
    }
  }
  for(pass = 0; pass < 2 && tx->round_sched < clip; pass++) {
    const uint8_t *set = pass == 0 ? tx->req_and : tx->req;
    i = tx->clip_next % tx->block_cnt;
    for(scanned = 0; scanned < tx->block_cnt && tx->round_sched < clip; scanned++) {
      if(bit_get(set, i) && !bit_get(tx->sched, i)) {
        bit_set(tx->sched, i);
        bit_set(tx->pending, i);
        tx->round_sched++;
        tx->clip_next = (uint8_t)((i + 1u) % tx->block_cnt);
      }
      i = (i + 1u) % tx->block_cnt;
    }
  }
  tx->next = 0;
}

static int tx_on_feedback_guarded(pqf_tx_t *tx, uint8_t type, const uint8_t *in, size_t len) {
  unsigned bl, any = 0;
  uint8_t rround;
  const uint8_t *bm;
  if(!(in[0] & PQF_F_GUARD) || len < PQF_HDR_LEN + PQF_GUARD_ECHO ||
     memcmp(in + PQF_HDR_LEN, tx->anchor, PQF_GUARD_ECHO) != 0) {
    tx->fb_drop_auth++;
    return PQF_EV_IGNORED;
  }
  if(type == PQF_T_ACK) {
    if(len != PQF_HDR_LEN + PQF_GUARD_ECHO) {
      tx->fb_drop_auth++;
      return PQF_EV_IGNORED;
    }
    tx->feedback_rx++;
    tx->state = PQF_TX_DONE;
    return PQF_EV_DONE;
  }
  if(type != PQF_T_NACK || tx->mode != PQF_MODE_SELECTIVE) {
    return PQF_EV_IGNORED;
  }
  bl = (tx->block_cnt + 7u) / 8u;
  if(len != PQF_HDR_LEN + PQF_GUARD_ECHO + 1u + bl || in[PQF_HDR_LEN + PQF_GUARD_ECHO] != bl) {
    tx->fb_drop_auth++;
    return PQF_EV_IGNORED;
  }
  bm = in + PQF_HDR_LEN + PQF_GUARD_ECHO + 1;
  for(unsigned i = 0; i < bl * 8u; i++) {
    if(bit_get(bm, i)) {
      if(i >= tx->block_cnt) {
        tx->fb_drop_auth++; /* bits beyond the message */
        return PQF_EV_IGNORED;
      }
      any++;
    }
  }
  if(!any) {
    tx->fb_drop_auth++; /* an empty NACK is not an ACK */
    return PQF_EV_IGNORED;
  }
  rround = in[3] & 0x0F;
  if(rround == (tx->round & 0x0F) && tx->fb_round != tx->round && last_pending_index(tx) < 0) {
    /* First NACK answering the current, completely sent round. */
    memcpy(tx->req, bm, bl);
    memcpy(tx->req_and, bm, bl);
    memset(tx->sched, 0, sizeof(tx->sched));
    tx->round_sched = 0;
    tx->fb_round = tx->round;
    tx->feedback_rx++;
    memset(tx->pending, 0, sizeof(tx->pending));
    if(new_round(tx) == PQF_EV_FAILED) {
      return PQF_EV_FAILED;
    }
    g_schedule(tx);
    return PQF_EV_RESEND;
  }
  if(tx->fb_round != 0xFF && rround == (tx->fb_round & 0x0F) &&
     (uint8_t)(tx->fb_round + 1u) == tx->round && tx->state == PQF_TX_SENDING) {
    /* Further NACK of the same round while its retransmission is running:
       merged, each block at most once per round. */
    for(unsigned i = 0; i < bl; i++) {
      tx->req[i] |= bm[i];
      tx->req_and[i] &= bm[i];
    }
    tx->fb_merged++;
    g_schedule(tx);
    return PQF_EV_RESEND;
  }
  tx->fb_drop_replay++;
  return PQF_EV_IGNORED;
}

static int tx_on_feedback_impl(pqf_tx_t *tx, const uint8_t *in, size_t len) {
  uint8_t type, msg_id, any = 0;
  uint16_t sid;
  if(tx->state != PQF_TX_SENDING && tx->state != PQF_TX_WAIT_FB) {
    return PQF_EV_IGNORED;
  }
  if(pqf_peek(in, len, &type, &sid, &msg_id) != 0 || sid != tx->session_id ||
     msg_id != tx->msg_id) {
    if(tx->guard) {
      tx->fb_drop_auth++;
    }
    return PQF_EV_IGNORED;
  }
  if(tx->guard) {
    return tx_on_feedback_guarded(tx, type, in, len);
  }
  if(type == PQF_T_ACK) {
    tx->feedback_rx++;
    tx->state = PQF_TX_DONE;
    return PQF_EV_DONE;
  }
  if(type != PQF_T_NACK || tx->mode != PQF_MODE_SELECTIVE || len < PQF_HDR_LEN + 1) {
    return PQF_EV_IGNORED;
  }
  {
    unsigned bl = in[PQF_HDR_LEN];
    if(bl != (tx->block_cnt + 7u) / 8u || len != PQF_HDR_LEN + 1 + bl) {
      return PQF_EV_IGNORED;
    }
    tx->feedback_rx++;
    memset(tx->pending, 0, sizeof(tx->pending));
    for(unsigned i = 0; i < tx->block_cnt; i++) {
      if(bit_get(in + PQF_HDR_LEN + 1, i)) {
        bit_set(tx->pending, i);
        any = 1;
      }
    }
  }
  if(!any) {
    tx->state = PQF_TX_DONE; /* empty NACK == ACK */
    return PQF_EV_DONE;
  }
  return new_round(tx);
}

static int tx_on_timeout_impl(pqf_tx_t *tx) {
  int last;
  if(tx->state != PQF_TX_WAIT_FB && tx->state != PQF_TX_SENDING) {
    return PQF_EV_IGNORED;
  }
  if(tx->mode == PQF_MODE_RAW) {
    set_all_pending(tx); /* whole-message retransmission */
  } else {
    /* Feedback lost or never triggered: re-send the final block as a probe;
       its END_OF_ROUND flag makes the receiver emit a fresh NACK/ACK. */
    memset(tx->pending, 0, sizeof(tx->pending));
    last = tx->block_cnt - 1;
    bit_set(tx->pending, (unsigned)last);
  }
  return new_round(tx);
}

uint32_t pqf_tx_timeout_ms(const pqf_tx_t *tx, uint32_t base_ms, uint32_t per_block_ms) {
  uint32_t n = tx->round_blocks ? tx->round_blocks : tx->block_cnt;
  uint8_t shift = tx->round < 3 ? tx->round : 3;
  return (base_ms + per_block_ms * n) << shift;
}

/* ------------------------------------------------------------------ */
/* Receiver                                                             */
/* ------------------------------------------------------------------ */

int pqf_tx_on_feedback(pqf_tx_t *tx, const uint8_t *in, size_t len) {
  pqf_tx_state_t before = tx->state;
  int r = tx_on_feedback_impl(tx, in, len);
  meta_tx_end(tx, before);
  return r;
}

int pqf_tx_on_timeout(pqf_tx_t *tx) {
  pqf_tx_state_t before = tx->state;
  int r = tx_on_timeout_impl(tx);
  meta_tx_end(tx, before);
  return r;
}

void pqf_tx_finish(pqf_tx_t *tx) {
  pqf_tx_state_t before = tx->state;
  if(tx->state == PQF_TX_SENDING || tx->state == PQF_TX_WAIT_FB) {
    tx->state = PQF_TX_DONE;
  }
  meta_tx_end(tx, before);
}

void pqf_rx_init(pqf_rx_t *rx, pqf_mode_t mode) {
  memset(rx, 0, sizeof(*rx));
  rx->mode = mode;
}

void pqf_rx_init_guarded(pqf_rx_t *rx, pqf_mode_t mode) {
  pqf_rx_init(rx, mode);
  rx->guard = 1;
  memset(rx->pool_idx, 0xFF, sizeof(rx->pool_idx));
}

/* `echo` is the anchor of the acknowledged message (guard only). */
static size_t write_ack(pqf_rx_t *rx, uint8_t *fb, size_t cap, uint16_t sid, uint8_t msg_id,
                        uint8_t cnt, const uint8_t *echo) {
  size_t n = PQF_HDR_LEN + (rx->guard ? PQF_GUARD_ECHO : 0u);
  if(cap < n) {
    return 0;
  }
  hdr_write(fb, PQF_T_ACK, rx->guard ? PQF_F_GUARD : 0, sid, msg_id, rx->round, 0, cnt);
  if(rx->guard) {
    memcpy(fb + PQF_HDR_LEN, echo, PQF_GUARD_ECHO);
  }
  rx->feedback_tx++;
  rx->bytes_tx += (uint32_t)n;
  return n;
}

static size_t write_nack(pqf_rx_t *rx, uint8_t *fb, size_t cap) {
  unsigned bl = (rx->block_cnt + 7u) / 8u;
  unsigned e = rx->guard ? PQF_GUARD_ECHO : 0u;
  if(cap < PQF_HDR_LEN + e + 1 + bl) {
    return 0;
  }
  hdr_write(fb, PQF_T_NACK, rx->guard ? PQF_F_GUARD : 0, rx->session_id, rx->msg_id, rx->round,
            0, rx->block_cnt);
  if(rx->guard) {
    memcpy(fb + PQF_HDR_LEN, rx->anchor, PQF_GUARD_ECHO);
  }
  fb[PQF_HDR_LEN + e] = (uint8_t)bl;
  memset(fb + PQF_HDR_LEN + e + 1, 0, bl);
  for(unsigned i = 0; i < rx->block_cnt; i++) {
    if(!bit_get(rx->have, i)) {
      bit_set(fb + PQF_HDR_LEN + e + 1, i);
    }
  }
  rx->feedback_tx++;
  rx->bytes_tx += PQF_HDR_LEN + e + 1 + bl;
  return PQF_HDR_LEN + e + 1 + bl;
}

static void place(pqf_rx_t *rx, unsigned idx, const uint8_t *p, uint16_t plen) {
  memcpy(rx->buf + (uint32_t)idx * rx->block_payload, p, plen);
}

/* ---------------- guarded receiver ---------------- */

static const uint8_t *g_stored(const pqf_rx_t *rx, unsigned i, uint16_t *plen) {
  *plen = block_len(rx->len, rx->block_payload, rx->block_cnt, i);
  return (i + 1u == rx->block_cnt) ? rx->last_buf : rx->buf + (uint32_t)i * rx->block_payload;
}

static void g_store(pqf_rx_t *rx, unsigned i, const uint8_t *link, const uint8_t *p,
                    uint16_t plen) {
  if(i + 1u == rx->block_cnt) {
    memcpy(rx->last_buf, p, plen);
    rx->last_len = plen;
  } else {
    memcpy(rx->buf + (uint32_t)i * rx->block_payload, p, plen);
  }
  memcpy(rx->link[i], link, PQF_GUARD_TAG);
}

static void g_evict(pqf_rx_t *rx, unsigned i) {
  bit_clr(rx->have, i);
  rx->have_n--;
}

/* Alternative-version pool (guard receiver). */
static int pool_find(const pqf_rx_t *rx, unsigned i, int from) {
  for(unsigned s = (unsigned)from; s < PQF_GUARD_ALT; s++) {
    if(rx->pool_idx[s] == i) {
      return (int)s;
    }
  }
  return -1;
}

static void pool_free_idx(pqf_rx_t *rx, unsigned i) {
  for(unsigned s = 0; s < PQF_GUARD_ALT; s++) {
    if(rx->pool_idx[s] == i) {
      rx->pool_idx[s] = 0xFF;
    }
  }
}

static int pool_add(pqf_rx_t *rx, unsigned i, const uint8_t *link, const uint8_t *p,
                    uint16_t plen) {
  if(plen > PQF_GUARD_ALT_PAYLOAD) {
    return -1;
  }
  for(unsigned s = 0; s < PQF_GUARD_ALT; s++) {
    if(rx->pool_idx[s] == 0xFF) {
      rx->pool_idx[s] = (uint8_t)i;
      rx->pool_len[s] = plen;
      memcpy(rx->pool_link[s], link, PQF_GUARD_TAG);
      memcpy(rx->pool_buf[s], p, plen);
      rx->pooled++;
      return (int)s;
    }
  }
  return -1;
}

/* 1 if the hash h of a version of block i matches the link of some stored
   version of block i - 1, or if no version of i - 1 is stored. */
static int g_consistent(const pqf_rx_t *rx, unsigned i, const uint8_t *h) {
  int s = -1, any = 0;
  if(i == 0) {
    return 1;
  }
  if(bit_get(rx->have, i - 1u)) {
    any = 1;
    if(memcmp(rx->link[i - 1u], h, PQF_GUARD_TAG) == 0) {
      return 1;
    }
  }
  while((s = pool_find(rx, i - 1u, s + 1)) >= 0) {
    any = 1;
    if(memcmp(rx->pool_link[s], h, PQF_GUARD_TAG) == 0) {
      return 1;
    }
  }
  return !any;
}

/* Hash expected for block i, or NULL while its predecessor is unverified. */
static const uint8_t *g_expected(const pqf_rx_t *rx, unsigned i) {
  if(i == 0) {
    return rx->anchor;
  }
  return bit_get(rx->verified, i - 1u) ? rx->link[i - 1u] : NULL;
}

/* Verifies tentatively stored blocks from i on, evicting the first failure. */
static void g_cascade(pqf_rx_t *rx, unsigned i) {
  uint8_t h[PQF_GUARD_TAG];
  uint16_t plen;
  const uint8_t *p;
  while(i < rx->block_cnt && !bit_get(rx->verified, i)) {
    int s = -1, ok = 0;
    if(bit_get(rx->have, i)) {
      p = g_stored(rx, i, &plen);
      g_hash(h, rx->session_id, rx->msg_id, rx->block_cnt, (uint8_t)i, rx->len,
             rx->block_payload, rx->link[i], p, plen);
      ok = memcmp(h, rx->link[i - 1u], PQF_GUARD_TAG) == 0;
      if(!ok) {
        g_evict(rx, i);
        rx->evicted++;
      }
    }
    /* The genuine version may be an alternative in the pool. */
    while(!ok && (s = pool_find(rx, i, s + 1)) >= 0) {
      g_hash(h, rx->session_id, rx->msg_id, rx->block_cnt, (uint8_t)i, rx->len,
             rx->block_payload, rx->pool_link[s], rx->pool_buf[s], rx->pool_len[s]);
      if(memcmp(h, rx->link[i - 1u], PQF_GUARD_TAG) == 0) {
        g_store(rx, i, rx->pool_link[s], rx->pool_buf[s], rx->pool_len[s]);
        bit_set(rx->have, i);
        rx->have_n++;
        ok = 1;
      }
    }
    pool_free_idx(rx, i);
    if(!ok) {
      return;
    }
    bit_set(rx->verified, i);
    rx->verified_n++;
    i++;
  }
}

static int rx_on_block_guarded(pqf_rx_t *rx, const uint8_t *in, size_t len,
                               uint8_t *fb, size_t cap, size_t *fb_len) {
  uint8_t msg_id = in[3] >> 4, idx = in[4], cnt = in[5];
  uint16_t sid = (uint16_t)((in[1] << 8) | in[2]);
  const uint8_t *anchor = in + PQF_HDR_LEN, *link = in + PQF_HDR_LEN + PQF_GUARD_TAG;
  const uint8_t *p = in + PQF_HDR_LEN + PQF_GUARD_EXT;
  const uint8_t *exp;
  uint8_t h[PQF_GUARD_TAG];
  uint16_t mlen, bp, plen;
  int eor = (in[0] & PQF_F_END_OF_ROUND) != 0;

  if(!(in[0] & PQF_F_GUARD) || len <= PQF_HDR_LEN + PQF_GUARD_EXT) {
    rx->drop_forged++;
    return PQF_EV_IGNORED;
  }
  mlen = get16(in + PQF_HDR_LEN + 2 * PQF_GUARD_TAG);
  bp = get16(in + PQF_HDR_LEN + 2 * PQF_GUARD_TAG + 2);
  plen = (uint16_t)(len - PQF_HDR_LEN - PQF_GUARD_EXT);
  if(cnt == 0 || idx >= cnt || cnt > PQF_GUARD_MAX_BLOCKS || bp == 0 ||
     bp > PQF_MAX_DGRAM - PQF_HDR_LEN - PQF_GUARD_EXT || mlen > PQF_MAX_MSG ||
     (uint32_t)(cnt - 1u) * bp >= mlen || (uint32_t)cnt * bp < mlen ||
     plen != block_len(mlen, bp, cnt, idx)) {
    rx->drop_forged++;
    return PQF_EV_IGNORED;
  }

  /* Replay of the completed message: re-ACK at round ends only. */
  if(rx->prev_valid && sid == rx->prev_session_id && msg_id == rx->prev_msg_id &&
     memcmp(anchor, rx->prev_anchor, PQF_GUARD_TAG) == 0 &&
     !(rx->state == PQF_RX_RECEIVING && memcmp(anchor, rx->anchor, PQF_GUARD_TAG) == 0)) {
    rx->dup_rx++;
    if(eor) {
      *fb_len = write_ack(rx, fb, cap, sid, msg_id, cnt, rx->prev_anchor);
      return PQF_EV_FEEDBACK;
    }
    return PQF_EV_NONE;
  }

  if(rx->state == PQF_RX_RECEIVING &&
     (sid != rx->session_id || msg_id != rx->msg_id ||
      memcmp(anchor, rx->anchor, PQF_GUARD_TAG) != 0 || mlen != rx->len ||
      bp != rx->block_payload || cnt != rx->block_cnt)) {
    /* Another message while receiving: only a sustained stream of one other
       message without progress on the current one replaces it. */
    if(rx->alt_count > 0 && sid == rx->alt_session_id && msg_id == rx->alt_msg_id &&
       memcmp(anchor, rx->alt_anchor, PQF_GUARD_TAG) == 0) {
      rx->alt_count++;
    } else {
      rx->alt_session_id = sid;
      rx->alt_msg_id = msg_id;
      memcpy(rx->alt_anchor, anchor, PQF_GUARD_TAG);
      rx->alt_count = 1;
    }
    if(rx->alt_count < PQF_GUARD_SWITCH_BLOCKS) {
      rx->drop_foreign++;
      return PQF_EV_IGNORED;
    }
    rx->state = PQF_RX_IDLE;
  }
  if(rx->state != PQF_RX_RECEIVING) {
    /* Bind the new message to the first block seen. */
    rx->state = PQF_RX_RECEIVING;
    rx->session_id = sid;
    rx->msg_id = msg_id;
    rx->block_cnt = cnt;
    rx->block_payload = bp;
    rx->len = mlen;
    memcpy(rx->anchor, anchor, PQF_GUARD_TAG);
    rx->have_n = 0;
    rx->verified_n = 0;
    rx->last_len = 0;
    rx->alt_count = 0;
    memset(rx->have, 0, sizeof(rx->have));
    memset(rx->verified, 0, sizeof(rx->verified));
    memset(rx->pool_idx, 0xFF, sizeof(rx->pool_idx));
  }
  rx->round = in[3] & 0x0F;
  rx->blocks_rx++;

  exp = g_expected(rx, idx);
  if(exp != NULL) {
    g_hash(h, sid, msg_id, cnt, idx, mlen, bp, link, p, plen);
    if(memcmp(h, exp, PQF_GUARD_TAG) != 0) {
      rx->drop_forged++; /* forged or corrupted: dropped whatever its order */
      return PQF_EV_IGNORED;
    }
    if(bit_get(rx->verified, idx)) {
      rx->dup_rx++;
    } else {
      if(!bit_get(rx->have, idx)) {
        rx->have_n++;
        bit_set(rx->have, idx);
      }
      g_store(rx, idx, link, p, plen); /* replaces an unverified version */
      pool_free_idx(rx, idx);
      bit_set(rx->verified, idx);
      rx->verified_n++;
      rx->alt_count = 0;
      g_cascade(rx, idx + 1u);
    }
  } else {
    /* Predecessor unverified: stored tentatively. Consistency with a stored
       version of the predecessor only decides which of two versions is kept
       as the primary one (a genuine block may follow a forged predecessor). */
    uint8_t hv[PQF_GUARD_TAG];
    g_hash(hv, sid, msg_id, cnt, idx, mlen, bp, link, p, plen);
    if(!bit_get(rx->have, idx)) {
      g_store(rx, idx, link, p, plen);
      bit_set(rx->have, idx);
      rx->have_n++;
      rx->alt_count = 0;
    } else {
      uint16_t sl;
      const uint8_t *sp = g_stored(rx, idx, &sl);
      int s = -1, dup = memcmp(rx->link[idx], link, PQF_GUARD_TAG) == 0 && sl == plen &&
                        memcmp(sp, p, plen) == 0;
      while(!dup && (s = pool_find(rx, idx, s + 1)) >= 0) {
        dup = rx->pool_len[s] == plen && memcmp(rx->pool_link[s], link, PQF_GUARD_TAG) == 0 &&
              memcmp(rx->pool_buf[s], p, plen) == 0;
      }
      if(dup) {
        rx->dup_rx++;
      } else {
        uint8_t hs[PQF_GUARD_TAG];
        int cv = g_consistent(rx, idx, hv), cs;
        g_hash(hs, sid, msg_id, cnt, idx, mlen, bp, rx->link[idx], sp, sl);
        cs = g_consistent(rx, idx, hs);
        rx->conflicts++;
        if(cv && !cs) {
          /* The new version becomes primary; the old one is kept if possible. */
          uint8_t ol[PQF_GUARD_TAG];
          memcpy(ol, rx->link[idx], PQF_GUARD_TAG);
          (void)pool_add(rx, idx, ol, sp, sl);
          g_store(rx, idx, link, p, plen);
        } else if(pool_add(rx, idx, link, p, plen) < 0) {
          if(!cv && cs) {
            rx->inconsistent++; /* pool full: keep the consistent version */
          } else {
            g_evict(rx, idx); /* pool full, undecidable: drop both, re-request */
            return PQF_EV_IGNORED;
          }
        }
      }
    }
  }

  if(rx->verified_n == rx->block_cnt) {
    memcpy(rx->buf + (uint32_t)(rx->block_cnt - 1u) * rx->block_payload, rx->last_buf,
           rx->last_len);
    rx->state = PQF_RX_COMPLETE;
    rx->prev_valid = 1;
    rx->prev_session_id = rx->session_id;
    rx->prev_msg_id = rx->msg_id;
    memcpy(rx->prev_anchor, rx->anchor, PQF_GUARD_TAG);
    *fb_len = write_ack(rx, fb, cap, rx->session_id, rx->msg_id, rx->block_cnt, rx->anchor);
    return PQF_EV_COMPLETE;
  }
  if(eor && rx->mode == PQF_MODE_SELECTIVE) {
    *fb_len = write_nack(rx, fb, cap);
    return PQF_EV_FEEDBACK;
  }
  return PQF_EV_NONE;
}

static int rx_on_block_impl(pqf_rx_t *rx, const uint8_t *in, size_t len,
                            uint8_t *fb, size_t cap, size_t *fb_len) {
  uint8_t type, msg_id, flags, idx, cnt;
  uint16_t sid, plen;
  int is_last, eor;

  *fb_len = 0;
  if(pqf_peek(in, len, &type, &sid, &msg_id) != 0 || type != PQF_T_DATA) {
    return PQF_EV_IGNORED;
  }
  if(rx->guard) {
    return rx_on_block_guarded(rx, in, len, fb, cap, fb_len);
  }
  flags = in[0] & 0x0F;
  idx = in[4];
  cnt = in[5];
  plen = (uint16_t)(len - PQF_HDR_LEN);
  eor = (flags & PQF_F_END_OF_ROUND) != 0;
  if(cnt == 0 || idx >= cnt || plen == 0) {
    return PQF_EV_ERROR;
  }

  /* Duplicate of the previously completed message: re-ACK at round ends. */
  if(rx->prev_valid && sid == rx->prev_session_id && msg_id == rx->prev_msg_id &&
     !(rx->state == PQF_RX_RECEIVING && sid == rx->session_id && msg_id == rx->msg_id)) {
    rx->dup_rx++;
    if(eor) {
      *fb_len = write_ack(rx, fb, cap, sid, msg_id, cnt, NULL);
      return PQF_EV_FEEDBACK;
    }
    return PQF_EV_NONE;
  }

  if(rx->state != PQF_RX_RECEIVING || sid != rx->session_id || msg_id != rx->msg_id) {
    /* Start of a new message. */
    rx->state = PQF_RX_RECEIVING;
    rx->session_id = sid;
    rx->msg_id = msg_id;
    rx->block_cnt = cnt;
    rx->block_payload = 0;
    rx->have_n = 0;
    rx->last_len = 0;
    rx->len = 0;
    memset(rx->have, 0, sizeof(rx->have));
  } else if(cnt != rx->block_cnt) {
    return PQF_EV_ERROR;
  }
  rx->round = in[3] & 0x0F;
  rx->blocks_rx++;

  is_last = (idx == cnt - 1);
  if(!is_last) {
    if(rx->block_payload == 0) {
      if((uint32_t)plen * cnt > PQF_MAX_MSG + plen) {
        return PQF_EV_ERROR;
      }
      rx->block_payload = plen;
    } else if(plen != rx->block_payload) {
      return PQF_EV_ERROR;
    }
  } else if(plen > PQF_MAX_DGRAM) {
    return PQF_EV_ERROR;
  }

  if(bit_get(rx->have, idx)) {
    rx->dup_rx++;
  } else {
    if(is_last) {
      memcpy(rx->last_buf, in + PQF_HDR_LEN, plen);
      rx->last_len = plen;
    } else {
      place(rx, idx, in + PQF_HDR_LEN, plen);
    }
    bit_set(rx->have, idx);
    rx->have_n++;
  }

  if(rx->have_n == rx->block_cnt) {
    uint32_t total;
    if(rx->block_cnt > 1 && (rx->block_payload == 0 || rx->last_len > rx->block_payload)) {
      return PQF_EV_ERROR;
    }
    total = (uint32_t)(rx->block_cnt - 1) * rx->block_payload + rx->last_len;
    if(total > PQF_MAX_MSG) {
      return PQF_EV_ERROR;
    }
    if(rx->block_cnt == 1) {
      rx->block_payload = rx->last_len;
    }
    memcpy(rx->buf + (uint32_t)(rx->block_cnt - 1) * rx->block_payload, rx->last_buf,
           rx->last_len);
    rx->len = (uint16_t)total;
    rx->state = PQF_RX_COMPLETE;
    rx->prev_valid = 1;
    rx->prev_session_id = rx->session_id;
    rx->prev_msg_id = rx->msg_id;
    *fb_len = write_ack(rx, fb, cap, rx->session_id, rx->msg_id, rx->block_cnt, NULL);
    return PQF_EV_COMPLETE;
  }

  if(eor && rx->mode == PQF_MODE_SELECTIVE) {
    *fb_len = write_nack(rx, fb, cap);
    return PQF_EV_FEEDBACK;
  }
  return PQF_EV_NONE;
}

int pqf_rx_on_block(pqf_rx_t *rx, const uint8_t *in, size_t len,
                    uint8_t *fb, size_t cap, size_t *fb_len) {
  pqf_rx_state_t before = rx->state;
  int r = rx_on_block_impl(rx, in, len, fb, cap, fb_len);
  if(before != PQF_RX_COMPLETE && rx->state == PQF_RX_COMPLETE) {
    meta_emit(PQF_META_RX_COMPLETE, rx->session_id, rx->msg_id, rx->block_cnt,
              rx->block_payload);
  }
  return r;
}

int pqf_rx_on_gap_timeout(pqf_rx_t *rx, uint8_t *fb, size_t cap, size_t *fb_len) {
  *fb_len = 0;
  if(rx->state != PQF_RX_RECEIVING || rx->mode != PQF_MODE_SELECTIVE) {
    return PQF_EV_NONE;
  }
  *fb_len = write_nack(rx, fb, cap);
  return PQF_EV_FEEDBACK;
}

const uint8_t *pqf_rx_msg(const pqf_rx_t *rx, uint16_t *len) {
  if(rx->state != PQF_RX_COMPLETE) {
    return NULL;
  }
  *len = rx->len;
  return rx->buf;
}

void pqf_rx_release(pqf_rx_t *rx) {
  if(rx->state == PQF_RX_COMPLETE) {
    rx->state = PQF_RX_IDLE;
  }
}
