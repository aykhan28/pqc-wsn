/*
 * Pillar 1 unit tests: KEM-Auth and the ML-KEM + ML-DSA-44 baseline.
 *
 *  - full handshakes at ML-KEM-512/768/1024 for both protocols: keys agree,
 *    message sizes match docs/ARCHITECTURE.md, cycle accounting matches the
 *    per-role pqm4 totals;
 *  - authentication: tampering with any message, a wrong static key, or a
 *    policy-digest mismatch aborts the handshake;
 *  - downgrade: proposals below the floor are refused locally, responders
 *    reject them, forged rejects can only raise the level;
 *  - determinism: identical seeds produce identical transcripts.
 */
#include <string.h>

#include "../src/crypto/drbg.h"
#include "../src/crypto/handshake.h"
#include "../src/crypto/pqc_cost.h"
#include "check.h"

#define ID_R 1u
#define ID_I 4u
#define ID_X 7u /* unrelated node */

typedef struct {
  uint8_t kem_pk[3][PQCW_KEM_PK_MAX], kem_sk[3][PQCW_KEM_SK_MAX];
  uint8_t sig_pk[PQCW_SIG_PK_LEN], sig_sk[PQCW_SIG_SK_LEN];
} node_keys_t;

static node_keys_t keys_r, keys_i, keys_x;
static pqcw_level_t g_ls = PQCW_L512;
static const uint8_t *g_override_pk; /* forces a wrong peer key when set */

static void provision(node_keys_t *k, uint16_t id) {
  for(int l = 0; l < 3; l++) {
    pqcw_provision_kem((pqcw_level_t)l, id, k->kem_pk[l], k->kem_sk[l]);
  }
  pqcw_provision_sig(id, k->sig_pk, k->sig_sk);
}

static node_keys_t *keys_of(uint16_t id) {
  return id == ID_R ? &keys_r : id == ID_I ? &keys_i : id == ID_X ? &keys_x : NULL;
}

static const uint8_t *lookup_kem(uint16_t id, void *arg) {
  (void)arg;
  if(g_override_pk) {
    return g_override_pk;
  }
  return keys_of(id) ? keys_of(id)->kem_pk[g_ls] : NULL;
}

static const uint8_t *lookup_sig(uint16_t id, void *arg) {
  (void)arg;
  if(g_override_pk) {
    return g_override_pk;
  }
  return keys_of(id) ? keys_of(id)->sig_pk : NULL;
}

static void cfg_for(pqcw_hs_cfg_t *c, pqcw_proto_t proto, pqcw_role_t role,
                    const pqcw_policy_t *pol) {
  uint16_t self = role == PQCW_ROLE_INITIATOR ? ID_I : ID_R;
  node_keys_t *k = keys_of(self);
  memset(c, 0, sizeof(*c));
  c->proto = proto;
  c->role = role;
  c->self_id = self;
  c->peer_id = ID_R;
  c->policy = pol;
  if(proto == PQCW_PROTO_KEM_AUTH) {
    c->own_sk = k->kem_sk[pol->static_level];
    c->own_pk = k->kem_pk[pol->static_level];
    c->lookup = lookup_kem;
  } else {
    c->own_sk = k->sig_sk;
    c->own_pk = k->sig_pk;
    c->lookup = lookup_sig;
  }
}

static pqcw_hs_t hs_i, hs_r;
static uint8_t m1[PQCW_HS_MSG_MAX], m2[PQCW_HS_MSG_MAX], m3[PQCW_HS_MSG_MAX];

static void seed_both(const char *tag) {
  pqcw_drbg_seed((const uint8_t *)tag, strlen(tag));
}

/* Runs a full handshake; returns 1 if both sides are established with equal keys. */
static int run_handshake(pqcw_proto_t proto, pqcw_level_t le, const pqcw_policy_t *pi,
                         const pqcw_policy_t *pr, size_t lens[3], uint64_t cyc[2]) {
  pqcw_hs_cfg_t ci, cr;
  size_t l1, l2, l3;
  int r;
  cfg_for(&ci, proto, PQCW_ROLE_INITIATOR, pi);
  cfg_for(&cr, proto, PQCW_ROLE_RESPONDER, pr);
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_init(&hs_r, &cr);
  pqcw_cost_take_pending();

  r = pqcw_hs_start(&hs_i, le, 0x1234, m1, sizeof(m1), &l1);
  if(r != PQCW_HS_SEND) return 0;
  uint64_t ci_cyc = pqcw_cost_take_pending();
  r = pqcw_hs_input(&hs_r, m1, l1, m2, sizeof(m2), &l2);
  if(r != PQCW_HS_SEND) return 0;
  uint64_t cr_cyc = pqcw_cost_take_pending();
  r = pqcw_hs_input(&hs_i, m2, l2, m3, sizeof(m3), &l3);
  if(r != PQCW_HS_SEND_DONE) return 0;
  ci_cyc += pqcw_cost_take_pending();
  size_t dummy;
  r = pqcw_hs_input(&hs_r, m3, l3, NULL, 0, &dummy);
  if(r != PQCW_HS_DONE) return 0;
  cr_cyc += pqcw_cost_take_pending();
  if(lens) {
    lens[0] = l1; lens[1] = l2; lens[2] = l3;
  }
  if(cyc) {
    cyc[0] = ci_cyc; cyc[1] = cr_cyc;
  }
  return pqcw_hs_established(&hs_i) && pqcw_hs_established(&hs_r) &&
         memcmp(hs_i.k_ir, hs_r.k_ir, PQCW_KEY_LEN) == 0 &&
         memcmp(hs_i.k_ri, hs_r.k_ri, PQCW_KEY_LEN) == 0 &&
         memcmp(hs_i.k_ir, hs_i.k_ri, PQCW_KEY_LEN) != 0;
}

static void test_full_handshakes(const pqcw_policy_t *pol) {
  /* Expected per-role cycles (docs/ARCHITECTURE.md, Section 2.5). */
  static const uint64_t ka_i[3] = { 1645492, 2181455, 2944250 };
  static const uint64_t ka_r[3] = { 1215930, 1487720, 1861019 };
  static const uint64_t sg_i[3] = { 6187170, 6723133, 7485928 };
  static const uint64_t sg_r[3] = { 5757608, 6029398, 6402697 };
  static const size_t ka_tot[3] = { 3189, 3893, 4757 };
  static const size_t sg_tot[3] = { 6493, 7197, 8061 };

  for(int p = 0; p < 2; p++) {
    for(int l = 0; l < 3; l++) {
      size_t lens[3];
      uint64_t cyc[2];
      char what[64];
      seed_both("full");
      int ok = run_handshake((pqcw_proto_t)p, (pqcw_level_t)l, pol, pol, lens, cyc);
      snprintf(what, sizeof(what), "%s L%d", p ? "SIG" : "KEM-Auth", l);
      CHECK(ok, "%s handshake established with matching keys", what);
      CHECK_EQ(lens[0] + lens[1] + lens[2], p ? sg_tot[l] : ka_tot[l], what);
      for(int m = 0; m < 3; m++) {
        CHECK_EQ(lens[m], pqcw_hs_msg_len((pqcw_proto_t)p, m + 1, (pqcw_level_t)l, PQCW_L512),
                 "message length vs pqcw_hs_msg_len");
      }
      CHECK_EQ(cyc[0], p ? sg_i[l] : ka_i[l], "initiator cycles");
      CHECK_EQ(cyc[1], p ? sg_r[l] : ka_r[l], "responder cycles");
      printf("  %-9s ML-KEM-%-4d bytes M1/M2/M3 = %4zu/%4zu/%4zu  cycles I/R = %7llu/%7llu\n",
             p ? "SIG" : "KEM-Auth", l == 0 ? 512 : l == 1 ? 768 : 1024, lens[0], lens[1],
             lens[2], (unsigned long long)cyc[0], (unsigned long long)cyc[1]);
      pqcw_hs_clear(&hs_i);
      pqcw_hs_clear(&hs_r);
    }
  }
}

static uint8_t g_mask = 0x01; /* bit(s) flipped by tamper_case */

/* Flips bits of the byte at `pos` of message `which` (1..3) and expects failure. */
static void tamper_case(pqcw_proto_t proto, int which, size_t pos, int expect, const char *what,
                        const pqcw_policy_t *pol) {
  pqcw_hs_cfg_t ci, cr;
  size_t l1, l2, l3, d;
  int r;
  seed_both("tamper");
  cfg_for(&ci, proto, PQCW_ROLE_INITIATOR, pol);
  cfg_for(&cr, proto, PQCW_ROLE_RESPONDER, pol);
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_init(&hs_r, &cr);
  pqcw_hs_start(&hs_i, PQCW_L768, 7, m1, sizeof(m1), &l1);
  if(which == 1) m1[pos] ^= g_mask;
  r = pqcw_hs_input(&hs_r, m1, l1, m2, sizeof(m2), &l2);
  if(which == 1 && r != PQCW_HS_SEND) {
    CHECK(r == expect, "%s: responder result %d, expected %d", what, r, expect);
    goto done;
  }
  if(which == 2) m2[pos] ^= g_mask;
  r = pqcw_hs_input(&hs_i, m2, l2, m3, sizeof(m3), &l3);
  if(which <= 2) {
    CHECK(r == expect, "%s: initiator result %d, expected %d", what, r, expect);
    CHECK(!pqcw_hs_established(&hs_i), "%s: initiator must not be established", what);
    goto done;
  }
  m3[pos] ^= g_mask;
  r = pqcw_hs_input(&hs_r, m3, l3, NULL, 0, &d);
  CHECK(r == expect, "%s: responder result %d, expected %d", what, r, expect);
  CHECK(!pqcw_hs_established(&hs_r), "%s: responder must not be established", what);
done:
  pqcw_hs_clear(&hs_i);
  pqcw_hs_clear(&hs_r);
}

static void test_tampering(const pqcw_policy_t *pol) {
  /* KEM-Auth, ML-KEM-768: M1 = hdr6|id2|offer1|nI16|pk1184|ct768 */
  tamper_case(PQCW_PROTO_KEM_AUTH, 1, 8, PQCW_HS_ERR_AUTH, "KA M1 offer bitmap (downgrade of offer)", pol);
  tamper_case(PQCW_PROTO_KEM_AUTH, 1, 12, PQCW_HS_ERR_AUTH, "KA M1 nonce", pol);
  tamper_case(PQCW_PROTO_KEM_AUTH, 1, 100, PQCW_HS_ERR_AUTH, "KA M1 ephemeral pk", pol);
  tamper_case(PQCW_PROTO_KEM_AUTH, 1, 25 + 1184 + 3, PQCW_HS_ERR_AUTH, "KA M1 ct_R", pol);
  tamper_case(PQCW_PROTO_KEM_AUTH, 2, 30, PQCW_HS_ERR_AUTH, "KA M2 ct_e", pol);
  tamper_case(PQCW_PROTO_KEM_AUTH, 2, 22 + 1088 + 5, PQCW_HS_ERR_AUTH, "KA M2 ct_I", pol);
  tamper_case(PQCW_PROTO_KEM_AUTH, 2, 22 + 1088 + 768 + 2, PQCW_HS_ERR_AUTH, "KA M2 tag_R", pol);
  g_mask = 0x40; /* Le bits 7-6: 768 -> 1024 in the response suite */
  tamper_case(PQCW_PROTO_KEM_AUTH, 2, 1, PQCW_HS_ERR_AUTH, "KA M2 suite level changed", pol);
  g_mask = 0x01; /* reserved low nibble of the suite byte */
  tamper_case(PQCW_PROTO_KEM_AUTH, 2, 1, PQCW_HS_ERR_PARSE, "KA M2 suite reserved bit", pol);
  tamper_case(PQCW_PROTO_KEM_AUTH, 3, 10, PQCW_HS_ERR_AUTH, "KA M3 tag_I", pol);
  /* Baseline: M2 = hdr6|nR16|ct1088|sig2420|tag16 */
  tamper_case(PQCW_PROTO_SIG, 1, 8, PQCW_HS_ERR_AUTH, "SIG M1 offer bitmap", pol);
  tamper_case(PQCW_PROTO_SIG, 2, 22 + 1088 + 50, PQCW_HS_ERR_AUTH, "SIG M2 signature", pol);
  tamper_case(PQCW_PROTO_SIG, 2, 30, PQCW_HS_ERR_AUTH, "SIG M2 ct_e", pol);
  tamper_case(PQCW_PROTO_SIG, 3, 100, PQCW_HS_ERR_AUTH, "SIG M3 signature", pol);
  tamper_case(PQCW_PROTO_SIG, 3, 6 + 2420 + 1, PQCW_HS_ERR_AUTH, "SIG M3 tag_I", pol);
}

static void test_wrong_keys_and_policy(const pqcw_policy_t *pol) {
  pqcw_policy_t other = *pol;
  /* Impersonation: the responder believes I's static key is X's key. */
  for(int p = 0; p < 2; p++) {
    pqcw_hs_cfg_t ci, cr;
    size_t l1, l2, l3;
    int r;
    seed_both("wrongkey");
    cfg_for(&ci, (pqcw_proto_t)p, PQCW_ROLE_INITIATOR, pol);
    cfg_for(&cr, (pqcw_proto_t)p, PQCW_ROLE_RESPONDER, pol);
    pqcw_hs_init(&hs_i, &ci);
    pqcw_hs_init(&hs_r, &cr);
    pqcw_hs_start(&hs_i, PQCW_L512, 9, m1, sizeof(m1), &l1);
    g_override_pk = p ? keys_x.sig_pk : keys_x.kem_pk[g_ls];
    r = pqcw_hs_input(&hs_r, m1, l1, m2, sizeof(m2), &l2);
    g_override_pk = NULL;
    CHECK(r == PQCW_HS_SEND, "responder answers M1 (%d)", r);
    r = pqcw_hs_input(&hs_i, m2, l2, m3, sizeof(m3), &l3);
    CHECK(r == PQCW_HS_ERR_AUTH || r == PQCW_HS_ERR_CRYPTO,
          "%s: initiator detects identity mismatch (%d)", p ? "SIG" : "KA", r);
    pqcw_hs_clear(&hs_i);
    pqcw_hs_clear(&hs_r);
  }
  /* Same epoch, different policy content -> different D_Pi -> MAC failure. */
  other.dc_max_pm = (uint16_t)(pol->dc_max_pm + 1);
  for(int p = 0; p < 2; p++) {
    seed_both("policy");
    CHECK(!run_handshake((pqcw_proto_t)p, PQCW_L512, pol, &other, NULL, NULL),
          "%s: policy digest mismatch must abort", p ? "SIG" : "KA");
    pqcw_hs_clear(&hs_i);
    pqcw_hs_clear(&hs_r);
  }
}

static void test_downgrade(const pqcw_policy_t *base) {
  pqcw_policy_t pol_i = *base, pol_r = *base;
  pqcw_hs_cfg_t ci, cr;
  size_t l1, l2, l3, d, lr;
  uint8_t rej[16];
  int r;

  /* 1. Local guard: an initiator with floor 768 refuses to propose 512. */
  pol_i.floor = PQCW_L768;
  cfg_for(&ci, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_INITIATOR, &pol_i);
  pqcw_hs_init(&hs_i, &ci);
  r = pqcw_hs_start(&hs_i, PQCW_L512, 1, m1, sizeof(m1), &l1);
  CHECK(r == PQCW_HS_ERR_POLICY, "proposal below own floor refused (%d)", r);
  pqcw_hs_clear(&hs_i);

  /* 2. Responder floor 768, initiator floor 512 proposes 512 -> REJECT(768)
        -> initiator raises to 768 and completes. Both share epoch/policy?
        No: different floors => different digests, so use a responder whose
        policy differs only in floor and an initiator that learns it via the
        authenticated policy update path; here both use pol_r for the final
        handshake and the initiator starts at 512 under a floor-512 offer. */
  pol_r.floor = PQCW_L768;
  pol_i = pol_r;
  pol_i.floor = PQCW_L512; /* stale local view; offer contains 512..1024 */
  seed_both("reject");
  cfg_for(&ci, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_INITIATOR, &pol_i);
  cfg_for(&cr, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_RESPONDER, &pol_r);
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_init(&hs_r, &cr);
  pqcw_hs_start(&hs_i, PQCW_L512, 2, m1, sizeof(m1), &l1);
  r = pqcw_hs_input(&hs_r, m1, l1, m2, sizeof(m2), &l2);
  CHECK(r == PQCW_HS_REJECT, "responder rejects level below its floor (%d)", r);
  CHECK(l2 == PQCW_HDR_LEN + 2 && m2[PQCW_HDR_LEN + 1] == PQCW_L768, "reject carries min_level 768");
  r = pqcw_hs_input(&hs_i, m2, l2, m1, sizeof(m1), &l1);
  CHECK(r == PQCW_HS_RETRY && hs_i.level == PQCW_L768, "initiator raises to 768 (%d)", r);
  /* Responder state is still IDLE; the new M1 is accepted at 768, but the
     digests differ (floors differ), so authentication must fail: a node with
     an outdated policy cannot complete. */
  r = pqcw_hs_input(&hs_r, m1, l1, m2, sizeof(m2), &l2);
  CHECK(r == PQCW_HS_SEND, "responder accepts 768 proposal (%d)", r);
  r = pqcw_hs_input(&hs_i, m2, l2, m3, sizeof(m3), &l3);
  CHECK(r == PQCW_HS_ERR_AUTH, "stale policy view cannot complete (%d)", r);
  pqcw_hs_clear(&hs_i);
  pqcw_hs_clear(&hs_r);

  /* 3. Forged rejects: equal, lower, foreign-session, and outside-offer
        rejects are ignored; the honest handshake then completes at 768. */
  seed_both("forged");
  pol_i = *base;
  pol_i.target = PQCW_L768; /* offer = {512, 768} */
  cfg_for(&ci, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_INITIATOR, &pol_i);
  cfg_for(&cr, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_RESPONDER, &pol_i);
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_init(&hs_r, &cr);
  pqcw_hs_start(&hs_i, PQCW_L768, 3, m1, sizeof(m1), &l1);
  lr = pqcw_hs_build_reject(rej, 3, pol_i.epoch, PQCW_L768, PQCW_L512, PQCW_REJ_LEVEL_BELOW_FLOOR, PQCW_L512);
  CHECK(pqcw_hs_input(&hs_i, rej, lr, m3, sizeof(m3), &d) == PQCW_HS_IGNORED, "lower reject ignored");
  lr = pqcw_hs_build_reject(rej, 3, pol_i.epoch, PQCW_L768, PQCW_L512, PQCW_REJ_LEVEL_BELOW_FLOOR, PQCW_L768);
  CHECK(pqcw_hs_input(&hs_i, rej, lr, m3, sizeof(m3), &d) == PQCW_HS_IGNORED, "equal reject ignored");
  lr = pqcw_hs_build_reject(rej, 3, pol_i.epoch, PQCW_L768, PQCW_L512, PQCW_REJ_LEVEL_BELOW_FLOOR, PQCW_L1024);
  CHECK(pqcw_hs_input(&hs_i, rej, lr, m3, sizeof(m3), &d) == PQCW_HS_IGNORED, "outside-offer reject ignored");
  lr = pqcw_hs_build_reject(rej, 99, pol_i.epoch, PQCW_L768, PQCW_L512, PQCW_REJ_LEVEL_BELOW_FLOOR, PQCW_L1024);
  CHECK(pqcw_hs_input(&hs_i, rej, lr, m3, sizeof(m3), &d) == PQCW_HS_IGNORED, "foreign-session reject ignored");
  CHECK(hs_i.level == PQCW_L768, "level unchanged by forged rejects");
  r = pqcw_hs_input(&hs_r, m1, l1, m2, sizeof(m2), &l2);
  r = r == PQCW_HS_SEND ? pqcw_hs_input(&hs_i, m2, l2, m3, sizeof(m3), &l3) : r;
  r = r == PQCW_HS_SEND_DONE ? pqcw_hs_input(&hs_r, m3, l3, NULL, 0, &d) : r;
  CHECK(r == PQCW_HS_DONE && hs_r.level == PQCW_L768, "honest handshake completes at 768 (%d)", r);
  pqcw_hs_clear(&hs_i);
  pqcw_hs_clear(&hs_r);

  /* 4. Epoch mismatch: responder REJECTs with its floor; initiator ignores it
        because it would not raise the level. */
  pol_r = *base;
  pol_r.epoch = (uint16_t)(base->epoch + 1);
  seed_both("epoch");
  cfg_for(&ci, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_INITIATOR, base);
  cfg_for(&cr, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_RESPONDER, &pol_r);
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_init(&hs_r, &cr);
  pqcw_hs_start(&hs_i, PQCW_L768, 4, m1, sizeof(m1), &l1);
  r = pqcw_hs_input(&hs_r, m1, l1, m2, sizeof(m2), &l2);
  CHECK(r == PQCW_HS_REJECT && m2[PQCW_HDR_LEN] == PQCW_REJ_POLICY_EPOCH, "epoch mismatch rejected");
  CHECK(pqcw_hs_input(&hs_i, m2, l2, m3, sizeof(m3), &d) == PQCW_HS_IGNORED,
        "epoch reject does not lower the level");
  pqcw_hs_clear(&hs_i);
  pqcw_hs_clear(&hs_r);
}

static void test_determinism(const pqcw_policy_t *pol) {
  static uint8_t a[PQCW_HS_MSG_MAX];
  pqcw_hs_cfg_t ci;
  size_t la, lb;
  cfg_for(&ci, PQCW_PROTO_KEM_AUTH, PQCW_ROLE_INITIATOR, pol);
  seed_both("det");
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_start(&hs_i, PQCW_L512, 5, a, sizeof(a), &la);
  pqcw_hs_clear(&hs_i);
  seed_both("det");
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_start(&hs_i, PQCW_L512, 5, m1, sizeof(m1), &lb);
  pqcw_hs_clear(&hs_i);
  CHECK(la == lb && memcmp(a, m1, la) == 0, "same seed -> identical M1");
  seed_both("det2");
  pqcw_hs_init(&hs_i, &ci);
  pqcw_hs_start(&hs_i, PQCW_L512, 5, m1, sizeof(m1), &lb);
  pqcw_hs_clear(&hs_i);
  CHECK(memcmp(a, m1, la) != 0, "different seed -> different M1");
}

int main(void) {
  pqcw_policy_t pol;
  pqcw_policy_default(&pol);
  provision(&keys_r, ID_R);
  provision(&keys_i, ID_I);
  provision(&keys_x, ID_X);
  test_full_handshakes(&pol);
  test_tampering(&pol);
  test_wrong_keys_and_policy(&pol);
  test_downgrade(&pol);
  test_determinism(&pol);
  return TEST_SUMMARY("test_handshake");
}
