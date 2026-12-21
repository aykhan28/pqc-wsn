/*
 * Pillar 2 unit tests: PQ-Frag block transfer.
 *
 *  - block payload formula matches scripts/frag_calc.py / Contiki-NG;
 *  - lossless transfer reassembles byte-exactly in both modes and all k;
 *  - scripted loss: the NACK bitmap names exactly the missing blocks and
 *    only those are retransmitted;
 *  - random loss on data AND feedback (deterministic PRNG, 300 seeds):
 *    every transfer completes within the round limit, and selective
 *    recovery transmits fewer bytes than whole-message retransmission;
 *  - total loss fails deterministically after max_rounds;
 *  - duplicates of a completed message are re-ACKed.
 */
#include <string.h>

#include "../src/transport/pqfrag.h"
#include "check.h"

static uint8_t msg[PQF_MAX_MSG];
static pqf_tx_t tx;
static pqf_rx_t rx;

static void fill_msg(uint16_t len, unsigned seed) {
  for(unsigned i = 0; i < len; i++) {
    msg[i] = (uint8_t)(xs32(&seed) >> 7);
  }
}

static void test_block_payload(void) {
  /* 1-hop (hc 6) and multi-hop (hc 31) values of docs/ARCHITECTURE.md 2.2. */
  CHECK_EQ(pqf_block_payload(1, 104, 6), 92, "k=1 1-hop chunk");
  CHECK_EQ(pqf_block_payload(1, 104, 31), 67, "k=1 multi-hop chunk");
  /* k=2, hc 31: frag1 = 64, last = 99 -> IPv6 payload 163 -> 163 - 8 - 6 = 149 */
  CHECK_EQ(pqf_block_payload(2, 104, 31), 149, "k=2 multi-hop block");
  /* k=3 adds one 96-byte middle fragment */
  CHECK_EQ(pqf_block_payload(3, 104, 31), 245, "k=3 multi-hop block");
  CHECK_EQ(pqf_block_payload(0, 104, 31), PQF_RAW_MAX_DGRAM - PQF_HDR_LEN, "raw block");
}

/* Event-driven transfer over a lossy channel.
   Returns 1 on success; accumulates datagram bytes on air in *bytes. */
static int transfer(pqf_mode_t mode, uint16_t len, uint16_t bp, unsigned seed,
                    unsigned loss_pm, unsigned *bytes, unsigned *rounds) {
  uint8_t dg[PQF_MAX_DGRAM], fb[64];
  size_t n, fbl;
  int ev = PQF_EV_NONE;
  pqf_rx_init(&rx, mode);
  if(pqf_tx_start(&tx, mode, 0xBEEF, 3, msg, len, bp, 12) != 0) {
    return 0;
  }
  *bytes = 0;
  for(;;) {
    int got_fb = 0, completed = 0;
    while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
      *bytes += (unsigned)n;
      if(xs32(&seed) % 1000 < loss_pm) {
        continue; /* data datagram lost */
      }
      ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
      if(ev == PQF_EV_COMPLETE) {
        completed = 1;
      }
      if(fbl > 0) {
        *bytes += (unsigned)fbl;
        if(xs32(&seed) % 1000 < loss_pm) {
          continue; /* feedback lost */
        }
        got_fb = 1;
        ev = pqf_tx_on_feedback(&tx, fb, fbl);
        if(ev == PQF_EV_DONE) {
          *rounds = tx.round;
          return completed || rx.state == PQF_RX_COMPLETE || rx.prev_valid;
        }
      }
    }
    if(!got_fb || tx.state == PQF_TX_WAIT_FB) {
      ev = pqf_tx_on_timeout(&tx);
      if(ev == PQF_EV_FAILED) {
        *rounds = tx.round;
        return 0;
      }
    }
  }
}

static void test_lossless(void) {
  uint16_t lens[] = { 22, 1593, 3189 % PQF_MAX_MSG, 4026 };
  for(unsigned li = 0; li < 4; li++) {
    for(unsigned k = 0; k <= 4; k++) {
      pqf_mode_t mode = k == 0 ? PQF_MODE_RAW : PQF_MODE_SELECTIVE;
      uint16_t bp = pqf_block_payload((uint8_t)k, 104, 31);
      unsigned bytes, rounds;
      uint16_t got;
      fill_msg(lens[li], 11u + li);
      int ok = transfer(mode, lens[li], bp, 1, 0, &bytes, &rounds);
      const uint8_t *m = pqf_rx_msg(&rx, &got);
      CHECK(ok && m && got == lens[li] && memcmp(m, msg, got) == 0,
            "lossless len=%u k=%u reassembles", lens[li], k);
      CHECK_EQ(rounds, 0, "lossless needs a single round");
    }
  }
}

static void test_scripted_nack(void) {
  uint8_t dg[PQF_MAX_DGRAM], fb[64];
  size_t n, fbl;
  uint16_t bp = pqf_block_payload(1, 104, 31); /* 67 B */
  uint16_t len = 1593;                         /* 24 blocks */
  unsigned idx = 0, resent[8], nres = 0;
  int ev = 0;

  fill_msg(len, 5);
  pqf_rx_init(&rx, PQF_MODE_SELECTIVE);
  pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 1, 1, msg, len, bp, 5);
  CHECK_EQ(tx.block_cnt, 24, "block count");
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    if(idx != 2 && idx != 5 && idx != 17) {
      ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
    }
    idx++;
  }
  CHECK(ev == PQF_EV_FEEDBACK && fb[0] >> 4 == PQF_T_NACK, "NACK after END_OF_ROUND block");
  CHECK_EQ(fbl, PQF_HDR_LEN + 1 + 3, "NACK length for 24 blocks");
  CHECK(fb[7] == 0x24 && fb[8] == 0x00 && fb[9] == 0x02, "bitmap marks blocks 2, 5, 17 only");
  CHECK(pqf_tx_on_feedback(&tx, fb, fbl) == PQF_EV_RESEND, "sender schedules resend");
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    resent[nres++] = dg[4];
    ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  }
  CHECK(nres == 3 && resent[0] == 2 && resent[1] == 5 && resent[2] == 17,
        "exactly the missing blocks are resent (%u)", nres);
  CHECK(ev == PQF_EV_COMPLETE && fb[0] >> 4 == PQF_T_ACK, "complete + ACK");
  CHECK(pqf_tx_on_feedback(&tx, fb, fbl) == PQF_EV_DONE, "sender done");
  {
    uint16_t got;
    const uint8_t *m = pqf_rx_msg(&rx, &got);
    CHECK(m && got == len && memcmp(m, msg, len) == 0, "byte-exact after recovery");
  }
  /* A late duplicate of the last block is re-ACKed, not re-assembled. */
  pqf_rx_release(&rx);
  pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 1, 1, msg, len, bp, 5);
  for(unsigned i = 0; i < 24; i++) {
    n = pqf_tx_next(&tx, dg, sizeof(dg));
  }
  ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  CHECK(ev == PQF_EV_FEEDBACK && fb[0] >> 4 == PQF_T_ACK, "duplicate re-ACKed");
}

static void test_random_loss(void) {
  unsigned sel_bytes = 0, raw_bytes = 0, sel_ok = 0, raw_ok = 0, max_r = 0;
  const unsigned seeds = 300, loss = 100; /* 10 % per datagram, both directions */
  uint16_t len = 3189;
  fill_msg(len, 99);
  for(unsigned s = 1; s <= seeds; s++) {
    unsigned b, r;
    uint16_t got;
    if(transfer(PQF_MODE_SELECTIVE, len, pqf_block_payload(2, 104, 31), s * 7919u, loss, &b, &r)) {
      const uint8_t *m = pqf_rx_msg(&rx, &got);
      sel_ok += (m && got == len && memcmp(m, msg, len) == 0);
      sel_bytes += b;
      max_r = r > max_r ? r : max_r;
    }
    if(transfer(PQF_MODE_RAW, len, pqf_block_payload(0, 104, 31), s * 7919u, loss, &b, &r)) {
      raw_ok++;
      raw_bytes += b;
    }
  }
  printf("  10%% datagram loss, %u seeds: selective ok=%u mean bytes=%u (max rounds %u); "
         "raw ok=%u mean bytes=%u\n", seeds, sel_ok, sel_bytes / (sel_ok ? sel_ok : 1), max_r,
         raw_ok, raw_bytes / (raw_ok ? raw_ok : 1));
  CHECK_EQ(sel_ok, seeds, "selective completes for every seed");
  CHECK(sel_bytes / sel_ok < raw_bytes / (raw_ok ? raw_ok : 1),
        "selective recovery sends fewer bytes than whole-message retransmission");
}

static void test_total_loss(void) {
  unsigned b, r;
  fill_msg(800, 3);
  CHECK(!transfer(PQF_MODE_SELECTIVE, 800, 67, 1, 1000, &b, &r), "total loss fails");
  CHECK_EQ(r, 13, "fails exactly after max_rounds (12) + 1");
  CHECK(tx.state == PQF_TX_FAILED, "sender in FAILED state");
  CHECK_EQ(pqf_tx_timeout_ms(&tx, 200, 20), (200u + 20u * 1u) << 3, "timeout backoff capped at <<3");
}

static void test_malformed(void) {
  uint8_t bad[16] = { 0 }, fb[64];
  size_t fbl;
  pqf_rx_init(&rx, PQF_MODE_SELECTIVE);
  CHECK(pqf_rx_on_block(&rx, bad, 3, fb, sizeof(fb), &fbl) == PQF_EV_IGNORED, "short datagram ignored");
  bad[0] = PQF_T_DATA << 4;
  bad[4] = 5;
  bad[5] = 5; /* idx >= cnt */
  CHECK(pqf_rx_on_block(&rx, bad, 10, fb, sizeof(fb), &fbl) == PQF_EV_ERROR, "idx >= cnt rejected");
  CHECK(pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 1, 1, msg, 4000, 8, 3) != 0, "> 255 blocks rejected");
}

int main(void) {
  test_block_payload();
  test_lossless();
  test_scripted_nack();
  test_random_loss();
  test_total_loss();
  test_malformed();
  return TEST_SUMMARY("test_pqfrag");
}
