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
 *
 * Guard (Phase 4.6), each against the unguarded engine where it applies:
 *  - guarded transfers stay byte-exact under random loss;
 *  - forged-NACK flood: one accepted NACK per round, bounded amplification,
 *    the transfer still completes (unguarded: the flood exhausts max_rounds);
 *  - forged feedback: wrong echo, bits beyond the message, empty NACK, stale
 *    round, early NACK and forged ACK are dropped;
 *  - corrupted-block injection ahead of the real block is dropped
 *    (unguarded: the corrupted block is delivered);
 *  - out-of-order poisoning is evicted and repaired by one NACK round;
 *  - replay of a completed message and foreign blocks do not reset reception;
 *  - fuzz: random forged/corrupted datagrams interleaved with lossy
 *    transfers never produce a wrong message.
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

/* ------------------------------------------------------------------ */
/* Guard                                                                */
/* ------------------------------------------------------------------ */
#define GBP(k) ((uint16_t)(pqf_block_payload((k), 104, 31) - PQF_GUARD_EXT))

static int msg_ok(uint16_t len) {
  uint16_t got;
  const uint8_t *m = pqf_rx_msg(&rx, &got);
  return m && got == len && memcmp(m, msg, len) == 0;
}

/* Forged guarded NACK requesting every block of the sender's message. */
static size_t forge_nack(uint8_t *o, const pqf_tx_t *t, uint8_t round, const uint8_t *echo) {
  unsigned bl = (t->block_cnt + 7u) / 8u;
  o[0] = (uint8_t)((PQF_T_NACK << 4) | PQF_F_GUARD);
  o[1] = (uint8_t)(t->session_id >> 8);
  o[2] = (uint8_t)t->session_id;
  o[3] = (uint8_t)((t->msg_id << 4) | (round & 0x0F));
  o[4] = 0;
  o[5] = t->block_cnt;
  memcpy(o + PQF_HDR_LEN, echo, PQF_GUARD_ECHO);
  o[PQF_HDR_LEN + PQF_GUARD_ECHO] = (uint8_t)bl;
  memset(o + PQF_HDR_LEN + PQF_GUARD_ECHO + 1, 0, bl);
  for(unsigned i = 0; i < t->block_cnt; i++) {
    o[PQF_HDR_LEN + PQF_GUARD_ECHO + 1 + i / 8] |= (uint8_t)(1u << (i % 8));
  }
  return PQF_HDR_LEN + PQF_GUARD_ECHO + 1 + bl;
}

/* Guarded event-driven transfer with optional adversary: every round, before
   the real feedback, `flood` forged full NACKs (correct echo: the adversary
   is on path); every delivered block is preceded, with probability
   poison_pm, by a corrupted copy of the next block. */
static int g_transfer(uint16_t len, uint16_t bp, unsigned seed, unsigned loss_pm,
                      unsigned flood, unsigned poison_pm, unsigned *bytes) {
  uint8_t dg[PQF_MAX_DGRAM], fdg[PQF_MAX_DGRAM], fb[64], fn[64];
  size_t n, fbl, fl;
  int ev = PQF_EV_NONE;
  pqf_rx_init_guarded(&rx, PQF_MODE_SELECTIVE);
  if(pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 0xBEEF, 3, msg, len, bp, 12) != 0) {
    return 0;
  }
  *bytes = 0;
  for(;;) {
    int got_fb = 0;
    while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
      *bytes += (unsigned)n;
      if(poison_pm && xs32(&seed) % 1000 < poison_pm && dg[4] + 1u < dg[5]) {
        /* Corrupted copy of the next block, delivered first. */
        size_t m = n;
        memcpy(fdg, dg, n);
        fdg[4] = (uint8_t)(dg[4] + 1u);
        fdg[0] &= (uint8_t)~PQF_F_END_OF_ROUND;
        if(fdg[4] + 1u == fdg[5]) { /* last block: its own length */
          m = PQF_HDR_LEN + PQF_GUARD_EXT + (size_t)(len - (uint32_t)(fdg[5] - 1u) * bp);
        }
        fdg[m - 1] ^= 0x5A;
        pqf_rx_on_block(&rx, fdg, m, fn, sizeof(fn), &fl);
      }
      if(xs32(&seed) % 1000 < loss_pm) {
        continue;
      }
      ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
      if(fbl > 0) {
        *bytes += (unsigned)fbl;
        for(unsigned f = 0; f < flood; f++) {
          fl = forge_nack(fn, &tx, tx.round, tx.anchor);
          pqf_tx_on_feedback(&tx, fn, fl);
        }
        if(xs32(&seed) % 1000 < loss_pm) {
          continue;
        }
        got_fb = 1;
        ev = pqf_tx_on_feedback(&tx, fb, fbl);
        if(ev == PQF_EV_DONE) {
          return rx.state == PQF_RX_COMPLETE || rx.prev_valid;
        }
      }
    }
    if(tx.state == PQF_TX_FAILED) {
      return 0;
    }
    if(!got_fb || tx.state == PQF_TX_WAIT_FB) {
      if(pqf_tx_on_timeout(&tx) == PQF_EV_FAILED) {
        return 0;
      }
    }
  }
}

static void test_guard_transfer(void) {
  unsigned ok = 0, b, bsum = 0, ub, usum = 0, r;
  uint16_t len = 3189;
  fill_msg(len, 99);
  for(unsigned k = 1; k <= 4; k++) {
    CHECK(g_transfer(len, GBP(k), 1, 0, 0, 0, &b) && msg_ok(len), "guarded lossless k=%u", k);
  }
  CHECK(g_transfer(4026, GBP(1), 1, 0, 0, 0, &b), "largest message (4026 B) at k=1");
  CHECK(pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 1, 1, msg, 4026, 40, 5) != 0,
        "more than PQF_GUARD_MAX_BLOCKS blocks rejected");
  for(unsigned s = 1; s <= 300; s++) {
    if(g_transfer(len, GBP(2), s * 7919u, 100, 0, 0, &b) && msg_ok(len)) {
      ok++;
      bsum += b;
    }
    transfer(PQF_MODE_SELECTIVE, len, pqf_block_payload(2, 104, 31), s * 7919u, 100, &ub, &r);
    usum += ub;
  }
  CHECK_EQ(ok, 300, "guarded transfer byte-exact under 10 % loss (300 seeds)");
  printf("  guard: 10%% loss mean bytes %u vs %u unguarded (+%.1f %%)\n", bsum / 300,
         usum / 300, 100.0 * ((double)bsum / usum - 1.0));
}

static void test_guard_nack_flood(void) {
  uint8_t dg[PQF_MAX_DGRAM], fb[64], fn[64];
  size_t n, fbl, fl;
  uint16_t len = 3189;
  unsigned b, accepted = 0, ok = 0, worst = 0;
  (void)accepted;
  fill_msg(len, 21);

  /* Unguarded: a burst of forged full NACKs exhausts the round limit. */
  pqf_rx_init(&rx, PQF_MODE_SELECTIVE);
  pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 7, 2, msg, len, pqf_block_payload(2, 104, 31), 12);
  while(pqf_tx_next(&tx, dg, sizeof(dg)) > 0) {
  }
  for(unsigned f = 0; f < 20; f++) {
    unsigned bl = (tx.block_cnt + 7u) / 8u;
    fn[0] = PQF_T_NACK << 4;
    fn[1] = 0;
    fn[2] = 7;
    fn[3] = (uint8_t)(2u << 4);
    fn[4] = 0;
    fn[5] = tx.block_cnt;
    fn[PQF_HDR_LEN] = (uint8_t)bl;
    memset(fn + PQF_HDR_LEN + 1, 0, bl);
    for(unsigned i = 0; i < tx.block_cnt; i++) {
      fn[PQF_HDR_LEN + 1 + i / 8] |= (uint8_t)(1u << (i % 8));
    }
    pqf_tx_on_feedback(&tx, fn, PQF_HDR_LEN + 1 + bl);
  }
  CHECK(tx.state == PQF_TX_FAILED, "unguarded: 20 forged NACKs exhaust max_rounds");

  /* Guarded: 100 forged NACKs after round 0, then the real NACK. */
  pqf_rx_init_guarded(&rx, PQF_MODE_SELECTIVE);
  pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 7, 2, msg, len, GBP(2), 12);
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    if(dg[4] != 3) {
      pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
    }
  }
  for(unsigned f = 0; f < 100; f++) {
    fl = forge_nack(fn, &tx, 0, tx.anchor);
    accepted += pqf_tx_on_feedback(&tx, fn, fl) == PQF_EV_RESEND;
  }
  CHECK_EQ(tx.round, 1, "guarded: 100 forged NACKs open a single round");
  CHECK_EQ(tx.fb_merged, 99, "guarded: further NACKs of the round merged");
  CHECK(tx.round_sched <= tx.block_cnt, "guarded: each block at most once per round");
  CHECK(pqf_tx_on_feedback(&tx, fb, fbl) == PQF_EV_RESEND, "real NACK merged into the round");
  {
    unsigned sent = 0;
    while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
      sent++;
      pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
    }
    CHECK(sent <= tx.block_cnt, "guarded: round 1 retransmits at most one message (%u)", sent);
  }
  CHECK(msg_ok(len), "guarded: message complete despite the flood");
  fl = forge_nack(fn, &tx, 0, tx.anchor);
  CHECK(pqf_tx_on_feedback(&tx, fn, fl) == PQF_EV_IGNORED && tx.fb_drop_replay == 1,
        "stale NACK of a finished round dropped");

  /* Sustained flood (10 forged NACKs per feedback) with loss, 100 seeds:
     completion and the amplification bound. */
  for(unsigned s = 1; s <= 100; s++) {
    if(g_transfer(len, GBP(2), s * 31u, 100, 10, 0, &b) && msg_ok(len)) {
      ok++;
    }
    {
      /* Budget, then at most ceil(cnt / 4) blocks per further round. */
      unsigned bound = (1u + PQF_GUARD_RETX_FACTOR) * tx.first_bytes +
                       (unsigned)tx.round * ((tx.block_cnt + 3u) / 4u) *
                           (PQF_HDR_LEN + PQF_GUARD_EXT + GBP(2));
      CHECK(tx.bytes_sent <= bound, "amplification bound (seed %u: %u > %u)", s,
            (unsigned)tx.bytes_sent, bound);
      worst = tx.bytes_sent * 100u / tx.first_bytes > worst ? tx.bytes_sent * 100u / tx.first_bytes
                                                          : worst;
    }
  }
  CHECK_EQ(ok, 100, "guarded: completes under a sustained NACK flood and 10 % loss");
  printf("  guard: NACK flood x10 + 10%% loss: worst sender bytes = %u.%02u x first round\n",
         worst / 100, worst % 100);
}

static void test_guard_bad_feedback(void) {
  uint8_t dg[PQF_MAX_DGRAM], fn[64], bad_echo[PQF_GUARD_ECHO] = { 1, 2, 3, 4 };
  size_t fl;
  uint16_t len = 900;
  fill_msg(len, 8);
  pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 9, 4, msg, len, GBP(2), 8);
  CHECK(pqf_tx_next(&tx, dg, sizeof(dg)) > 0, "first block sent");
  fl = forge_nack(fn, &tx, 0, tx.anchor);
  CHECK(pqf_tx_on_feedback(&tx, fn, fl) == PQF_EV_IGNORED, "NACK before the round was sent dropped");
  while(pqf_tx_next(&tx, dg, sizeof(dg)) > 0) {
  }
  fl = forge_nack(fn, &tx, 0, bad_echo);
  CHECK(pqf_tx_on_feedback(&tx, fn, fl) == PQF_EV_IGNORED, "wrong echo dropped");
  fl = forge_nack(fn, &tx, 1, tx.anchor);
  CHECK(pqf_tx_on_feedback(&tx, fn, fl) == PQF_EV_IGNORED, "wrong round dropped");
  fl = forge_nack(fn, &tx, 0, tx.anchor);
  fn[fl - 1] |= 0x80; /* bit beyond block_cnt */
  CHECK(tx.block_cnt % 8 != 0 && pqf_tx_on_feedback(&tx, fn, fl) == PQF_EV_IGNORED,
        "bits beyond the message dropped");
  fl = forge_nack(fn, &tx, 0, tx.anchor);
  memset(fn + PQF_HDR_LEN + PQF_GUARD_ECHO + 1, 0, fl - PQF_HDR_LEN - PQF_GUARD_ECHO - 1);
  CHECK(pqf_tx_on_feedback(&tx, fn, fl) == PQF_EV_IGNORED && tx.state != PQF_TX_DONE,
        "empty NACK is not an ACK");
  fl = forge_nack(fn, &tx, 0, tx.anchor);
  CHECK(pqf_tx_on_feedback(&tx, fn, fl - 1) == PQF_EV_IGNORED, "truncated NACK dropped");
  fn[0] = (uint8_t)((PQF_T_ACK << 4) | PQF_F_GUARD);
  memcpy(fn + PQF_HDR_LEN, bad_echo, PQF_GUARD_ECHO);
  CHECK(pqf_tx_on_feedback(&tx, fn, PQF_HDR_LEN + PQF_GUARD_ECHO) == PQF_EV_IGNORED &&
        tx.state == PQF_TX_WAIT_FB, "forged ACK with wrong echo dropped");
  fn[0] = PQF_T_ACK << 4;
  CHECK(pqf_tx_on_feedback(&tx, fn, PQF_HDR_LEN) == PQF_EV_IGNORED, "unguarded ACK dropped");
  CHECK_EQ(tx.fb_drop_auth, 6, "authentication / format drops counted");
  CHECK_EQ(tx.fb_drop_replay, 2, "freshness drops counted");
}

/* Corrupted copy of block i+1 delivered right before the real block i+1. */
static void test_guard_corrupt_inject(void) {
  uint8_t dg[PQF_MAX_DGRAM], prev[PQF_MAX_DGRAM], fb[64];
  size_t n, pn = 0, fbl;
  uint16_t len = 1593;
  for(int guard = 0; guard <= 1; guard++) {
    fill_msg(len, 4);
    if(guard) {
      pqf_rx_init_guarded(&rx, PQF_MODE_SELECTIVE);
      pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 5, 1, msg, len, GBP(2), 8);
    } else {
      pqf_rx_init(&rx, PQF_MODE_SELECTIVE);
      pqf_tx_start(&tx, PQF_MODE_SELECTIVE, 5, 1, msg, len, pqf_block_payload(2, 104, 31), 8);
    }
    while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
      if(dg[4] > 0 && dg[4] + 1u < dg[5]) {
        memcpy(prev, dg, n); /* adversary copies the header, corrupts the payload */
        pn = n;
        prev[pn - 1] ^= 0xFF;
        pqf_rx_on_block(&rx, prev, pn, fb, sizeof(fb), &fbl);
      }
      pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
    }
    if(guard) {
      CHECK(msg_ok(len), "guarded: corrupted blocks rejected, message byte-exact");
      CHECK(rx.drop_forged == (unsigned)tx.block_cnt - 2u, "guarded: every forged block dropped (%u)",
            (unsigned)rx.drop_forged);
    } else {
      uint16_t got;
      const uint8_t *m = pqf_rx_msg(&rx, &got);
      CHECK(m && memcmp(m, msg, len) != 0, "unguarded: the corrupted message is delivered");
    }
  }
}

/* Poisoned blocks stored before their predecessor are evicted and repaired. */
static void test_guard_out_of_order(void) {
  uint8_t dg[PQF_MAX_DGRAM], fake[PQF_MAX_DGRAM], fb[64];
  size_t n, fbl, fn = 0;
  uint16_t len = 1593;
  int ev = 0;
  fill_msg(len, 12);
  pqf_rx_init_guarded(&rx, PQF_MODE_SELECTIVE);
  pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 6, 2, msg, len, GBP(2), 8);
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    if(dg[4] == 0) {
      continue; /* block 0 lost */
    }
    if(dg[4] == 2) {
      memcpy(fake, dg, n);
      fn = n;
      fake[fn - 1] ^= 0x01;
      pqf_rx_on_block(&rx, fake, fn, fb, sizeof(fb), &fbl); /* forged 2 first */
      continue;                                              /* real 2 lost */
    }
    if(dg[4] == 4) {
      memcpy(fake, dg, n);
      fake[n - 1] ^= 0x01;
      pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);     /* real 4 */
      pqf_rx_on_block(&rx, fake, n, fb, sizeof(fb), &fbl);   /* then forged 4 */
      continue;
    }
    ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  }
  CHECK(ev == PQF_EV_FEEDBACK, "NACK at the end of round 0");
  CHECK_EQ(rx.conflicts, 1, "two versions of unverified block 4: conflict");
  CHECK(pqf_tx_on_feedback(&tx, fb, fbl) == PQF_EV_RESEND, "NACK accepted");
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  }
  CHECK(rx.evicted >= 1 || rx.pooled >= 1, "forged block 2 replaced at verification (evicted %u, pooled %u)",
        (unsigned)rx.evicted, (unsigned)rx.pooled);
  if(ev == PQF_EV_FEEDBACK) {
    CHECK(pqf_tx_on_feedback(&tx, fb, fbl) == PQF_EV_RESEND, "second repair round");
    while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
      ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
    }
  }
  CHECK(ev == PQF_EV_COMPLETE && msg_ok(len), "byte-exact after repair (round %u)", tx.round);
}

/* Experiment G attacker: after every forwarded block i it injects a
   corrupted copy of block i + 1 ahead of the genuine one. With one genuine
   block lost, the pool keeps the genuine versions of the following
   (unverifiable) blocks, so the repair round requests the lost block only. */
static void test_guard_lookahead_poison(void) {
  uint8_t dg[PQF_MAX_DGRAM], fake[PQF_MAX_DGRAM], fb[64], nack[64];
  size_t n, fbl = 0, nl = 0;
  uint16_t len = 2600;
  int ev = 0;
  unsigned req = 0;
  fill_msg(len, 21);
  pqf_rx_init_guarded(&rx, PQF_MODE_SELECTIVE);
  pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 8, 3, msg, len, GBP(2), 8);
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    uint8_t i = dg[4], cnt = dg[5];
    if(i != 2) {
      ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
      if(ev == PQF_EV_FEEDBACK) {
        memcpy(nack, fb, fbl);
        nl = fbl;
      }
    }
    if(i + 1u < cnt) {
      memcpy(fake, dg, n);
      fake[0] &= (uint8_t)~PQF_F_END_OF_ROUND;
      fake[4] = (uint8_t)(i + 1u);
      for(size_t b = PQF_HDR_LEN + PQF_GUARD_EXT; b < n; b++) {
        fake[b] ^= 0xA5;
      }
      pqf_rx_on_block(&rx, fake, n, fb, sizeof(fb), &fbl);
    }
  }
  CHECK(nl > 0 && (nack[0] >> 4) == PQF_T_NACK, "NACK at the end of round 0");
  for(unsigned i = 0; i < tx.block_cnt; i++) {
    req += (nack[PQF_HDR_LEN + PQF_GUARD_ECHO + 1 + i / 8] >> (i % 8)) & 1u;
  }
  CHECK(req == 1 && (nack[PQF_HDR_LEN + PQF_GUARD_ECHO + 1] & 0x04),
        "only the lost block 2 requested (%u of %u)", req, (unsigned)tx.block_cnt);
  CHECK(rx.pooled >= 1, "genuine block 3 kept in the pool");
  CHECK(pqf_tx_on_feedback(&tx, nack, nl) == PQF_EV_RESEND, "NACK accepted");
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  }
  CHECK(ev == PQF_EV_COMPLETE && msg_ok(len), "complete after one repaired block (round %u)",
        tx.round);
}

static void test_guard_replay_foreign(void) {
  uint8_t dg[PQF_MAX_DGRAM], old[8][PQF_MAX_DGRAM], fb[64];
  size_t n, on[8], fbl;
  unsigned k = 0;
  uint16_t len = 900;
  int ev = PQF_EV_NONE;
  fill_msg(len, 30);
  pqf_rx_init_guarded(&rx, PQF_MODE_SELECTIVE);
  pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 11, 1, msg, len, GBP(2), 8);
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    memcpy(old[k], dg, n);
    on[k++] = n;
    ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  }
  CHECK(ev == PQF_EV_COMPLETE, "message 1 complete");
  pqf_rx_release(&rx);
  ev = pqf_rx_on_block(&rx, old[k - 1], on[k - 1], fb, sizeof(fb), &fbl);
  CHECK(ev == PQF_EV_FEEDBACK && fb[0] >> 4 == PQF_T_ACK, "replayed last block only re-ACKed");
  ev = pqf_rx_on_block(&rx, old[0], on[0], fb, sizeof(fb), &fbl);
  CHECK(ev == PQF_EV_NONE && rx.state == PQF_RX_IDLE, "replayed block does not restart reception");

  /* Message 2 in progress; blocks of the old message 1 and of a third
     message are dropped without resetting it. */
  fill_msg(len, 31);
  pqf_tx_start_guarded(&tx, PQF_MODE_SELECTIVE, 11, 2, msg, len, GBP(2), 8);
  n = pqf_tx_next(&tx, dg, sizeof(dg));
  pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  {
    uint8_t other[PQF_MAX_DGRAM];
    memcpy(other, dg, n);
    other[3] = (uint8_t)((5u << 4) | (other[3] & 0x0F)); /* foreign msg_id */
    for(unsigned i = 0; i < PQF_GUARD_SWITCH_BLOCKS - 1u; i++) {
      CHECK(pqf_rx_on_block(&rx, other, n, fb, sizeof(fb), &fbl) == PQF_EV_IGNORED,
            "foreign block %u dropped", i);
    }
  }
  CHECK_EQ(rx.drop_foreign, PQF_GUARD_SWITCH_BLOCKS - 1u, "foreign blocks counted");
  while((n = pqf_tx_next(&tx, dg, sizeof(dg))) > 0) {
    ev = pqf_rx_on_block(&rx, dg, n, fb, sizeof(fb), &fbl);
  }
  CHECK(ev == PQF_EV_COMPLETE && msg_ok(len), "message 2 completes despite foreign blocks");
}

/* Fuzz: random corrupted copies (header or payload bit flips) and random
   forged NACKs interleaved with lossy guarded transfers. */
static void test_guard_fuzz(void) {
  unsigned ok = 0, wrong = 0, b;
  uint16_t len = 3189;
  fill_msg(len, 77);
  for(unsigned s = 1; s <= 200; s++) {
    int r = g_transfer(len, GBP(3), s * 104729u, 100, s % 4, 300, &b);
    if(r && msg_ok(len)) {
      ok++;
    } else if(r) {
      wrong++;
    } else {
      printf("  fuzz seed %u: not complete: round %u state %d have %u/%u verified %u evicted %u "
             "conflicts %u forged %u clipped %u\n", s, tx.round, tx.state, rx.have_n,
             rx.block_cnt, rx.verified_n, (unsigned)rx.evicted, (unsigned)rx.conflicts,
             (unsigned)rx.drop_forged, (unsigned)tx.fb_clipped);
    }
  }
  CHECK_EQ(wrong, 0, "never a wrong message");
  /* Liveness under combined 10 % loss, 30 % poisoning and NACK floods is
     probabilistic (12-round limit); safety (above) is not. */
  CHECK(ok >= 198, "fuzz: >= 99 %% complete (%u/200)", ok);
  printf("  guard fuzz: %u/200 complete, 0 wrong messages\n", ok);
}

int main(void) {
  test_block_payload();
  test_lossless();
  test_scripted_nack();
  test_random_loss();
  test_total_loss();
  test_malformed();
  test_guard_transfer();
  test_guard_nack_flood();
  test_guard_bad_feedback();
  test_guard_corrupt_inject();
  test_guard_out_of_order();
  test_guard_lookahead_poison();
  test_guard_replay_foreign();
  test_guard_fuzz();
  return TEST_SUMMARY("test_pqfrag");
}
