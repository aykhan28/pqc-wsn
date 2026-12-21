#include "pqfrag.h"

#include <string.h>

#define FRAG1_HDR 4u
#define FRAGN_HDR 5u
#define UDP_HDR 8u

static int bit_get(const uint8_t *bm, unsigned i) { return (bm[i >> 3] >> (i & 7)) & 1; }
static void bit_set(uint8_t *bm, unsigned i) { bm[i >> 3] |= (uint8_t)(1u << (i & 7)); }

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

int pqf_tx_start(pqf_tx_t *tx, pqf_mode_t mode, uint16_t session_id, uint8_t msg_id,
                 const uint8_t *msg, uint16_t len, uint16_t block_payload, uint8_t max_rounds) {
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
    if(cap < PQF_HDR_LEN + plen) {
      return 0;
    }
    hdr_write(out, PQF_T_DATA, flags, tx->session_id, tx->msg_id, tx->round, (uint8_t)i,
              tx->block_cnt);
    memcpy(out + PQF_HDR_LEN, tx->msg + off, plen);
    tx->pending[i >> 3] &= (uint8_t)~(1u << (i & 7));
    tx->next++;
    tx->round_blocks++;
    tx->blocks_sent++;
    tx->bytes_sent += PQF_HDR_LEN + plen;
    return PQF_HDR_LEN + plen;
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

int pqf_tx_on_feedback(pqf_tx_t *tx, const uint8_t *in, size_t len) {
  uint8_t type, msg_id, any = 0;
  uint16_t sid;
  if(tx->state != PQF_TX_SENDING && tx->state != PQF_TX_WAIT_FB) {
    return PQF_EV_IGNORED;
  }
  if(pqf_peek(in, len, &type, &sid, &msg_id) != 0 || sid != tx->session_id ||
     msg_id != tx->msg_id) {
    return PQF_EV_IGNORED;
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

int pqf_tx_on_timeout(pqf_tx_t *tx) {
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

void pqf_rx_init(pqf_rx_t *rx, pqf_mode_t mode) {
  memset(rx, 0, sizeof(*rx));
  rx->mode = mode;
}

static size_t write_ack(pqf_rx_t *rx, uint8_t *fb, size_t cap, uint16_t sid, uint8_t msg_id,
                        uint8_t cnt) {
  if(cap < PQF_HDR_LEN) {
    return 0;
  }
  hdr_write(fb, PQF_T_ACK, 0, sid, msg_id, rx->round, 0, cnt);
  rx->feedback_tx++;
  rx->bytes_tx += PQF_HDR_LEN;
  return PQF_HDR_LEN;
}

static size_t write_nack(pqf_rx_t *rx, uint8_t *fb, size_t cap) {
  unsigned bl = (rx->block_cnt + 7u) / 8u;
  if(cap < PQF_HDR_LEN + 1 + bl) {
    return 0;
  }
  hdr_write(fb, PQF_T_NACK, 0, rx->session_id, rx->msg_id, rx->round, 0, rx->block_cnt);
  fb[PQF_HDR_LEN] = (uint8_t)bl;
  memset(fb + PQF_HDR_LEN + 1, 0, bl);
  for(unsigned i = 0; i < rx->block_cnt; i++) {
    if(!bit_get(rx->have, i)) {
      bit_set(fb + PQF_HDR_LEN + 1, i);
    }
  }
  rx->feedback_tx++;
  rx->bytes_tx += PQF_HDR_LEN + 1 + bl;
  return PQF_HDR_LEN + 1 + bl;
}

static void place(pqf_rx_t *rx, unsigned idx, const uint8_t *p, uint16_t plen) {
  memcpy(rx->buf + (uint32_t)idx * rx->block_payload, p, plen);
}

int pqf_rx_on_block(pqf_rx_t *rx, const uint8_t *in, size_t len,
                    uint8_t *fb, size_t cap, size_t *fb_len) {
  uint8_t type, msg_id, flags, idx, cnt;
  uint16_t sid, plen;
  int is_last, eor;

  *fb_len = 0;
  if(pqf_peek(in, len, &type, &sid, &msg_id) != 0 || type != PQF_T_DATA) {
    return PQF_EV_IGNORED;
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
      *fb_len = write_ack(rx, fb, cap, sid, msg_id, cnt);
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
    *fb_len = write_ack(rx, fb, cap, rx->session_id, rx->msg_id, rx->block_cnt);
    return PQF_EV_COMPLETE;
  }

  if(eor && rx->mode == PQF_MODE_SELECTIVE) {
    *fb_len = write_nack(rx, fb, cap);
    return PQF_EV_FEEDBACK;
  }
  return PQF_EV_NONE;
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
