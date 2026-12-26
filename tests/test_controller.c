/*
 * Pillar 3 unit tests: adaptive controller, policy and rate limiter.
 *
 *  - invariant I1 (floor <= Le <= target) under 20 000 adversarial random
 *    decisions, rejects and policy updates;
 *  - I2 hysteresis: raises immediately, lowers one step after `hyst` windows;
 *  - I3 rejects only raise; I4 stale/replayed policies are refused;
 *  - k is non-increasing in ETX; predicted energy grows with the level;
 *  - policy serialization round-trips and the digest covers every field;
 *  - the responder rate limiter enforces per-peer and total budgets.
 */
#include <string.h>

#include "../src/adaptive/controller.h"
#include "../src/adaptive/policy.h"
#include "../src/adaptive/ratelimit.h"
#include "../src/adaptive/admission.h"
#include "../src/crypto/hkdf.h"
#include "check.h"

static pqcw_ctrl_in_t rich(void) {
  pqcw_ctrl_in_t in = { 10000000u, 86400u, 5, 128, -60 }; /* 10 kJ for one day */
  return in;
}

static pqcw_ctrl_in_t starved(void) {
  pqcw_ctrl_in_t in = { 1000u, 31536000u, 5, 128, -60 }; /* 1 J for one year */
  return in;
}

static void test_hysteresis(void) {
  pqcw_policy_t p;
  pqcw_ctrl_t c;
  pqcw_ctrl_out_t o;
  pqcw_ctrl_in_t in;
  pqcw_policy_default(&p);
  pqcw_ctrl_init(&c, &p, NULL);

  in = rich();
  pqcw_ctrl_decide(&c, &in, &o);
  CHECK_EQ(o.level, PQCW_L1024, "rich budget selects target level");
  in = starved();
  pqcw_ctrl_decide(&c, &in, &o);
  CHECK_EQ(o.level, PQCW_L1024, "1st starved window keeps level");
  pqcw_ctrl_decide(&c, &in, &o);
  CHECK_EQ(o.level, PQCW_L1024, "2nd starved window keeps level");
  pqcw_ctrl_decide(&c, &in, &o);
  CHECK_EQ(o.level, PQCW_L768, "3rd starved window lowers by exactly one step");
  for(int i = 0; i < 2; i++) {
    pqcw_ctrl_decide(&c, &in, &o);
  }
  CHECK_EQ(o.level, PQCW_L768, "next step needs another full hysteresis period");
  pqcw_ctrl_decide(&c, &in, &o);
  CHECK_EQ(o.level, PQCW_L512, "second lowering reaches the floor");
  for(int i = 0; i < 10; i++) {
    pqcw_ctrl_decide(&c, &in, &o);
  }
  CHECK_EQ(o.level, PQCW_L512, "never below the floor");
  CHECK(o.t_rk_s > p.t_rk_min_s && o.t_rk_s <= p.t_rk_max_s, "starved floor stretches T_rk (%u)",
        (unsigned)o.t_rk_s);
  in = rich();
  pqcw_ctrl_decide(&c, &in, &o);
  CHECK_EQ(o.level, PQCW_L1024, "raise is immediate");
}

static void test_rejects_and_policy(void) {
  pqcw_policy_t p, q;
  pqcw_ctrl_t c;
  pqcw_policy_default(&p);
  p.target = PQCW_L768;
  pqcw_ctrl_init(&c, &p, NULL);
  CHECK(pqcw_ctrl_on_reject(&c, PQCW_L768, PQCW_L512) == PQCW_LEVEL_NONE, "lower reject ignored");
  CHECK(pqcw_ctrl_on_reject(&c, PQCW_L768, PQCW_L768) == PQCW_LEVEL_NONE, "equal reject ignored");
  CHECK(pqcw_ctrl_on_reject(&c, PQCW_L512, PQCW_L1024) == PQCW_LEVEL_NONE, "above-target reject ignored");
  CHECK(pqcw_ctrl_on_reject(&c, PQCW_L512, 7) == PQCW_LEVEL_NONE, "invalid level ignored");
  CHECK(pqcw_ctrl_on_reject(&c, PQCW_L512, PQCW_L768) == PQCW_L768, "raising reject honoured");

  q = p;
  CHECK(pqcw_ctrl_policy_update(&c, &q) != 0, "same epoch refused (replay)");
  q.epoch = 0;
  CHECK(pqcw_ctrl_policy_update(&c, &q) != 0, "older epoch refused");
  q.epoch = (uint16_t)(p.epoch + 1);
  q.floor = PQCW_L1024;
  CHECK(pqcw_ctrl_policy_update(&c, &q) != 0, "floor > target refused (invalid)");
  q.target = PQCW_L1024;
  CHECK(pqcw_ctrl_policy_update(&c, &q) == 0, "newer valid policy accepted");
  CHECK_EQ(c.level, PQCW_L1024, "level re-clamped to the raised floor");
}

static void test_invariant_fuzz(void) {
  pqcw_policy_t p;
  pqcw_ctrl_t c;
  pqcw_ctrl_out_t o;
  unsigned s = 0xC0FFEEu, violations = 0;
  pqcw_policy_default(&p);
  pqcw_ctrl_init(&c, &p, NULL);
  for(int i = 0; i < 20000; i++) {
    pqcw_ctrl_in_t in;
    unsigned r = xs32(&s);
    in.e_rem_mj = xs32(&s) % 5000000u;
    in.t_life_rem_s = 1u + xs32(&s) % 40000000u;
    in.dc_pm = (uint16_t)(xs32(&s) % 1001u);
    in.etx_x128 = (uint16_t)(xs32(&s) % 2048u);
    in.rssi_dbm = (int16_t)(-100 + (int)(xs32(&s) % 70u));
    if(r % 7 == 0) {
      pqcw_ctrl_on_reject(&c, (uint8_t)(xs32(&s) % 4u), (uint8_t)(xs32(&s) % 4u));
    }
    if(r % 997 == 0) {
      pqcw_policy_t q = c.policy;
      q.epoch++;
      q.floor = (uint8_t)(xs32(&s) % 3u);
      q.target = (uint8_t)(q.floor + xs32(&s) % (3u - q.floor));
      pqcw_ctrl_policy_update(&c, &q);
    }
    pqcw_ctrl_decide(&c, &in, &o);
    if(o.level < c.policy.floor || o.level > c.policy.target || o.k < 1 || o.k > PQCW_K_MAX ||
       o.t_rk_s < c.policy.t_rk_min_s || o.t_rk_s > c.policy.t_rk_max_s) {
      violations++;
    }
  }
  CHECK_EQ(violations, 0, "I1 and output bounds over 20000 adversarial decisions");
}

static void test_k_and_energy(void) {
  pqcw_policy_t p;
  pqcw_ctrl_t c;
  uint8_t prev = PQCW_K_MAX;
  pqcw_policy_default(&p);
  pqcw_ctrl_init(&c, &p, NULL);
  for(uint16_t etx = 128; etx < 1024; etx += 8) {
    uint8_t k = pqcw_ctrl_k(&c, etx, -60);
    CHECK(k <= prev && k >= 1, "k non-increasing in ETX (etx=%u k=%u)", etx, k);
    prev = k;
  }
  CHECK(pqcw_ctrl_k(&c, 128, -95) < pqcw_ctrl_k(&c, 128, -60), "weak RSSI lowers k");
  uint32_t e512 = pqcw_ctrl_predict_uj(&c, PQCW_L512, 2, 128);
  uint32_t e768 = pqcw_ctrl_predict_uj(&c, PQCW_L768, 2, 128);
  uint32_t e1024 = pqcw_ctrl_predict_uj(&c, PQCW_L1024, 2, 128);
  printf("  predicted initiator energy per handshake (k=2, ETX=1): %u / %u / %u uJ\n",
         (unsigned)e512, (unsigned)e768, (unsigned)e1024);
  CHECK(e512 < e768 && e768 < e1024, "energy grows with the level");
  CHECK(pqcw_ctrl_predict_uj(&c, PQCW_L512, 2, 384) > e512, "energy grows with ETX");
}

static void test_policy_codec(void) {
  pqcw_policy_t p, q;
  uint8_t ser[PQCW_POLICY_LEN], d0[32], d1[32];
  pqcw_policy_default(&p);
  pqcw_policy_serialize(&p, ser);
  CHECK(pqcw_policy_parse(ser, &q) == 0 && memcmp(&p, &q, sizeof(p)) == 0, "round-trip");
  pqcw_policy_digest(&p, d0);
  for(unsigned i = 0; i < PQCW_POLICY_LEN - 1; i++) {
    uint8_t t[PQCW_POLICY_LEN];
    memcpy(t, ser, sizeof(t));
    t[i] ^= 1;
    pqcw_sha256(d1, t, sizeof(t));
    CHECK(memcmp(d0, d1, 32) != 0, "digest covers byte %u", i);
  }
  ser[15] = 1;
  CHECK(pqcw_policy_parse(ser, &q) != 0, "reserved byte must be zero");
  CHECK_EQ(pqcw_policy_offer(&p), 0x07, "offer for [512, 1024]");
}

static void test_ratelimit(void) {
  pqcw_rl_t rl;
  pqcw_rl_init(&rl, 60, 2, 3);
  CHECK(pqcw_rl_allow(&rl, 4, 10) && pqcw_rl_allow(&rl, 4, 11), "two INITs per peer allowed");
  CHECK(!pqcw_rl_allow(&rl, 4, 12), "third INIT from same peer dropped");
  CHECK(pqcw_rl_allow(&rl, 5, 13), "other peer allowed");
  CHECK(!pqcw_rl_allow(&rl, 6, 14), "total budget enforced");
  CHECK(pqcw_rl_allow(&rl, 4, 61), "new window resets budgets");
  CHECK_EQ(rl.dropped, 2, "dropped counter");
}

/* Congestion-aware admission control (Phase 4.6). */
static void test_admission(void) {
  pqcw_adm_cfg_t cfg;
  pqcw_adm_t st;
  pqcw_adm_in_t calm = { 1, 150, 8, 1000 }, in;
  unsigned seed = 5, prev_max = 0;
  pqcw_adm_cfg_default(&cfg, 0);
  pqcw_adm_init(&st);

  CHECK_EQ(pqcw_adm_signals(&cfg, &calm), 0, "calm network: no signal");
  CHECK_EQ(pqcw_adm_check(&st, &cfg, &calm, 7), 0, "calm network admits immediately");
  in = calm;
  in.has_parent = 0;
  CHECK_EQ(pqcw_adm_signals(&cfg, &in), PQCW_ADM_NO_PARENT, "no parent");
  in = calm;
  in.etx_x128 = 257;
  CHECK_EQ(pqcw_adm_signals(&cfg, &in), PQCW_ADM_ETX, "ETX above 2.0");
  in.etx_x128 = 256;
  CHECK_EQ(pqcw_adm_signals(&cfg, &in), 0, "ETX exactly at the threshold is calm");
  in = calm;
  in.qfree = 3;
  CHECK_EQ(pqcw_adm_signals(&cfg, &in), PQCW_ADM_QUEUE, "queue nearly full");
  in = calm;
  in.since_switch_s = 59;
  CHECK_EQ(pqcw_adm_signals(&cfg, &in), PQCW_ADM_UNSTABLE, "recent parent switch");

  /* Exponential back-off: windows 8, 16, 32, 64, 120, 120 ... s; total
     deferral of one start bounded by max_defer_s, then forced admission. */
  in = calm;
  in.etx_x128 = 600;
  for(int rep = 0; rep < 200; rep++) {
    unsigned total = 0, n = 0, d;
    pqcw_adm_init(&st);
    while((d = pqcw_adm_check(&st, &cfg, &in, xs32(&seed))) != 0) {
      unsigned w = 8u << (n < 15 ? n : 15);
      w = w > 120 ? 120 : w;
      CHECK(d >= 1 && d <= w, "deferral %u within window %u (attempt %u)", d, w, n);
      total += d;
      n++;
      CHECK(n < 100, "terminates");
      if(n >= 100) {
        break;
      }
    }
    CHECK(total <= cfg.max_defer_s, "total deferral %u <= max_defer_s", total);
    CHECK_EQ(st.forced, 1, "admitted after the deferral cap");
    prev_max = total > prev_max ? total : prev_max;
  }
  CHECK(prev_max == cfg.max_defer_s, "cap reached exactly when signals persist");

  /* A calm check resets the window. */
  pqcw_adm_init(&st);
  pqcw_adm_check(&st, &cfg, &in, 1000);
  pqcw_adm_check(&st, &cfg, &in, 1000);
  CHECK_EQ(st.attempts, 2, "two deferrals");
  CHECK_EQ(pqcw_adm_check(&st, &cfg, &calm, 1), 0, "calm admits");
  CHECK(st.attempts == 0 && st.deferred_s == 0, "window and budget reset");
  CHECK_EQ(st.deferrals, 2, "deferrals counted");

  /* TSCH defaults are slower and longer. */
  pqcw_adm_cfg_default(&cfg, 1);
  CHECK(cfg.base_s == 30 && cfg.max_window_s == 480 && cfg.max_defer_s == 900,
        "TSCH back-off parameters");
}

int main(void) {
  test_hysteresis();
  test_rejects_and_policy();
  test_invariant_fuzz();
  test_k_and_energy();
  test_policy_codec();
  test_ratelimit();
  test_admission();
  return TEST_SUMMARY("test_controller");
}
