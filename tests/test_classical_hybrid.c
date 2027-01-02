/*
 * Unit tests and known-answer test vectors for Phase 4.8b:
 *   1. RFC 7748 s6.1 X25519 test vector + all-zero low-order point rejection
 *   2. RFC 8032 s7.1 Ed25519 TEST 1, TEST 2, TEST 3 + tamper rejection
 *   3. ML-KEM-512 NIST KAT count=0 (keypair_derand, enc_derand, dec)
 *   4. Non-standard X-Wing-style QSF combiner (order + domain separation)
 *   5. Classical (X25519 + Ed25519) handshake: sizes, keys, cycles, attacks
 *   6. Hybrid (X25519 + ML-KEM-512, KEM-Auth) handshake: sizes, keys, cycles, attacks
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/adaptive/policy.h"
#include "../src/crypto/drbg.h"
#include "../src/crypto/handshake.h"
#include "../src/crypto/hkdf.h"
#include "../src/crypto/pqc_cost.h"
#include "../src/crypto/pqc_prim.h"
#include "check.h"
#include "fips202.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"

/* Declared in PQClean ML-KEM-512 clean kem.h. */
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                                                 const uint8_t *coins);
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

static void from_hex(uint8_t *out, size_t n, const char *hex) {
  for(size_t i = 0; i < n; i++) {
    unsigned hi = 0, lo = 0;
    char c0 = hex[2 * i], c1 = hex[2 * i + 1];
    hi = (unsigned)(c0 >= 'a' ? c0 - 'a' + 10 : c0 >= 'A' ? c0 - 'A' + 10 : c0 - '0');
    lo = (unsigned)(c1 >= 'a' ? c1 - 'a' + 10 : c1 >= 'A' ? c1 - 'A' + 10 : c1 - '0');
    out[i] = (uint8_t)((hi << 4) | lo);
  }
}

static int is_zero(const uint8_t *buf, size_t n) {
  uint8_t acc = 0;
  for(size_t i = 0; i < n; i++) {
    acc |= buf[i];
  }
  return acc == 0;
}

/* ------------------------------------------------------------------ */
/* 1. RFC 7748 Section 6.1 X25519 known test vector                     */
/* ------------------------------------------------------------------ */
static void test_rfc7748_x25519(void) {
  uint8_t sk_a[32], pk_a_exp[32], pk_a[32];
  uint8_t sk_b[32], pk_b_exp[32], pk_b[32];
  uint8_t ss_exp[32], ss_ab[32], ss_ba[32];
  uint8_t zero_pk[32] = { 0 };
  uint8_t low_order[32] = { 0 };

  from_hex(sk_a, 32, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  from_hex(pk_a_exp, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  from_hex(sk_b, 32, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  from_hex(pk_b_exp, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  from_hex(ss_exp, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

  crypto_x25519_public_key(pk_a, sk_a);
  crypto_x25519_public_key(pk_b, sk_b);
  CHECK(memcmp(pk_a, pk_a_exp, 32) == 0, "RFC 7748 s6.1 Alice public key");
  CHECK(memcmp(pk_b, pk_b_exp, 32) == 0, "RFC 7748 s6.1 Bob public key");

  CHECK_EQ(pqcw_x25519_dh(ss_ab, sk_a, pk_b), 0, "RFC 7748 s6.1 DH(a, K_B)");
  CHECK_EQ(pqcw_x25519_dh(ss_ba, sk_b, pk_a), 0, "RFC 7748 s6.1 DH(b, K_A)");
  CHECK(memcmp(ss_ab, ss_exp, 32) == 0, "RFC 7748 s6.1 shared secret A->B");
  CHECK(memcmp(ss_ba, ss_exp, 32) == 0, "RFC 7748 s6.1 shared secret B->A");

  /* RFC 7748 s6.1: low-order points (0, 1) must produce all-zero and be rejected. */
  CHECK(pqcw_x25519_dh(ss_ab, sk_a, zero_pk) != 0, "RFC 7748 s6.1 reject zero peer_pk");
  CHECK(is_zero(ss_ab, 32), "rejected X25519 output wiped");
  low_order[0] = 1u;
  CHECK(pqcw_x25519_dh(ss_ab, sk_a, low_order) != 0, "RFC 7748 s6.1 reject u=1 low-order point");
}

/* ------------------------------------------------------------------ */
/* 2. RFC 8032 Section 7.1 Ed25519 known test vectors (TEST 1..3)       */
/* ------------------------------------------------------------------ */
static void check_ed25519_vec(const char *name, const char *sk_hex, const char *pk_hex,
                              const uint8_t *msg, size_t mlen, const char *sig_hex) {
  uint8_t seed[32], sk[64], pk[32], pk_exp[32], sig[64], sig_exp[64];
  from_hex(seed, 32, sk_hex);
  from_hex(pk_exp, 32, pk_hex);
  from_hex(sig_exp, 64, sig_hex);

  crypto_ed25519_key_pair(sk, pk, seed);
  CHECK(memcmp(pk, pk_exp, 32) == 0, "%s: public key", name);
  CHECK_EQ(pqcw_ed25519_sign(sig, msg, mlen, sk), 0, name);
  CHECK(memcmp(sig, sig_exp, 64) == 0, "%s: signature", name);
  CHECK_EQ(pqcw_ed25519_verify(sig, msg, mlen, pk), 0, name);

  /* Flip a bit in the signature -> must fail verification. */
  sig[0] ^= 0x01u;
  CHECK(pqcw_ed25519_verify(sig, msg, mlen, pk) != 0, "%s: tampered sig rejected", name);
  sig[0] ^= 0x01u;
  /* Flip a bit in the public key -> must fail verification. */
  pk[0] ^= 0x01u;
  CHECK(pqcw_ed25519_verify(sig, msg, mlen, pk) != 0, "%s: wrong pk rejected", name);
}

static void test_rfc8032_ed25519(void) {
  const uint8_t m2[1] = { 0x72u };
  const uint8_t m3[2] = { 0xafu, 0x82u };

  check_ed25519_vec(
    "RFC 8032 TEST 1",
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    NULL, 0,
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

  check_ed25519_vec(
    "RFC 8032 TEST 2",
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    m2, sizeof(m2),
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

  check_ed25519_vec(
    "RFC 8032 TEST 3",
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    m3, sizeof(m3),
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
    "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
}

/* ------------------------------------------------------------------ */
/* 3. ML-KEM-512 NIST KAT count=0 (matches PQClean META.yml SHA-256)    */
/* ------------------------------------------------------------------ */
static void test_mlkem512_kat(void) {
  uint8_t kp_coins[64], enc_coins[32];
  uint8_t pk[800], sk[1632], ct[768], ss_e[32], ss_d[32];
  uint8_t h[32], h_exp[32], ss_exp[32];

  from_hex(kp_coins, 64,
           "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d"
           "b505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a");
  from_hex(enc_coins, 32,
           "eb4a7c66ef4eba2ddb38c88d8bc706b1d639002198172a7b1942eca8f6c001ba");

  CHECK_EQ(PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, kp_coins), 0,
           "ML-KEM-512 KAT keypair_derand");
  CHECK_EQ(PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct, ss_e, pk, enc_coins), 0,
           "ML-KEM-512 KAT enc_derand");
  CHECK_EQ(PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss_d, ct, sk), 0,
           "ML-KEM-512 KAT dec");

  from_hex(h_exp, 32, "852523749efd2b78d1074e5de629060312cd9397933a19ddb7482cfda5e92614");
  pqcw_sha256(h, pk, sizeof(pk));
  CHECK(memcmp(h, h_exp, 32) == 0, "ML-KEM-512 KAT pk SHA-256");

  from_hex(h_exp, 32, "76b3c6fff2deee21d88352d54b5ee859198e4d088d9ef9bfb4cca9337e16783a");
  pqcw_sha256(h, sk, sizeof(sk));
  CHECK(memcmp(h, h_exp, 32) == 0, "ML-KEM-512 KAT sk SHA-256");

  from_hex(h_exp, 32, "24c70cd6e421179021ceafe8f55174621a05d3ce98c26a291248c5dec264a32b");
  pqcw_sha256(h, ct, sizeof(ct));
  CHECK(memcmp(h, h_exp, 32) == 0, "ML-KEM-512 KAT ct SHA-256");

  from_hex(ss_exp, 32, "b4c8e3c4115f9511f2fddb288c4b78c5cd7c89d2d4d321f46b4edc54ddf0eb36");
  CHECK(memcmp(ss_e, ss_exp, 32) == 0, "ML-KEM-512 KAT ss_e");
  CHECK(memcmp(ss_d, ss_exp, 32) == 0, "ML-KEM-512 KAT ss_d");
}

/* ------------------------------------------------------------------ */
/* 4. Hybrid QSF combiner order and domain separation                   */
/* ------------------------------------------------------------------ */
static void test_hybrid_combiner(void) {
  uint8_t ss_pq[32], ss_x[32], pk_r[32], pk_i[32];
  uint8_t out[32], ref[32], swapped[32];
  uint8_t cat[4u * 32u + 8u];
  static const uint8_t label[8] = { 'K', 'A', 'W', '1', '-', 'H', 'Y', 'B' };

  for(size_t i = 0; i < 32; i++) {
    ss_pq[i] = (uint8_t)(0x10u + i);
    ss_x[i] = (uint8_t)(0x40u + i);
    pk_r[i] = (uint8_t)(0x70u + i);
    pk_i[i] = (uint8_t)(0xa0u + i);
  }
  pqcw_hybrid_combine(out, ss_pq, ss_x, pk_r, pk_i);

  memcpy(cat, ss_pq, 32);
  memcpy(cat + 32, ss_x, 32);
  memcpy(cat + 64, pk_r, 32);
  memcpy(cat + 96, pk_i, 32);
  memcpy(cat + 128, label, 8);
  sha3_256(ref, cat, sizeof(cat));
  CHECK(memcmp(out, ref, 32) == 0, "hybrid combiner exact SHA3-256 input order");

  /* Swapping PQ and X25519 secrets must change the output (PQ-first enforced). */
  pqcw_hybrid_combine(swapped, ss_x, ss_pq, pk_r, pk_i);
  CHECK(memcmp(out, swapped, 32) != 0, "hybrid combiner distinguishes PQ vs X25519 order");

  /* Swapping responder/initiator shares must change the output. */
  pqcw_hybrid_combine(swapped, ss_pq, ss_x, pk_i, pk_r);
  CHECK(memcmp(out, swapped, 32) != 0, "hybrid combiner distinguishes pk_xR vs pk_xI order");
}

/* ------------------------------------------------------------------ */
/* Helpers for protocol tests                                           */
/* ------------------------------------------------------------------ */
typedef struct {
  uint8_t pk_i[PQCW_KEM_PK_MAX];
  uint8_t sk_i[PQCW_KEM_SK_MAX];
  uint8_t pk_r[PQCW_KEM_PK_MAX];
  uint8_t sk_r[PQCW_KEM_SK_MAX];
  uint16_t id_i;
  uint16_t id_r;
} pair_t;

static const uint8_t *lookup_peer(uint16_t peer_id, void *arg) {
  const pair_t *p = (const pair_t *)arg;
  if(peer_id == p->id_i) {
    return p->pk_i;
  }
  if(peer_id == p->id_r) {
    return p->pk_r;
  }
  return NULL;
}

static void init_pair(pqcw_proto_t proto, pair_t *p, pqcw_policy_t *pol, pqcw_hs_t *hi,
                      pqcw_hs_t *hr) {
  pqcw_hs_cfg_t ci, cr;
  memset(p, 0, sizeof(*p));
  p->id_i = 4u;
  p->id_r = 1u;
  pqcw_policy_default(pol);
  if(proto == PQCW_PROTO_CLASSICAL) {
    pqcw_provision_ed25519(p->id_i, p->pk_i, p->sk_i);
    pqcw_provision_ed25519(p->id_r, p->pk_r, p->sk_r);
  } else {
    pqcw_provision_kem(PQCW_L512, p->id_i, p->pk_i, p->sk_i);
    pqcw_provision_kem(PQCW_L512, p->id_r, p->pk_r, p->sk_r);
  }
  memset(&ci, 0, sizeof(ci));
  ci.proto = proto;
  ci.role = PQCW_ROLE_INITIATOR;
  ci.self_id = p->id_i;
  ci.peer_id = p->id_r;
  ci.policy = pol;
  ci.own_sk = p->sk_i;
  ci.own_pk = p->pk_i;
  ci.lookup = lookup_peer;
  ci.lookup_arg = p;

  cr = ci;
  cr.role = PQCW_ROLE_RESPONDER;
  cr.self_id = p->id_r;
  cr.peer_id = 0;
  cr.own_sk = p->sk_r;
  cr.own_pk = p->pk_r;

  CHECK_EQ(pqcw_hs_init(hi, &ci), 0, "hs_init I");
  CHECK_EQ(pqcw_hs_init(hr, &cr), 0, "hs_init R");
}

/* ------------------------------------------------------------------ */
/* 5. Classical handshake tests                                         */
/* ------------------------------------------------------------------ */
static void test_classical_handshake(void) {
  pair_t pair;
  pqcw_policy_t pol;
  pqcw_hs_t hi, hr;
  uint8_t m1[256], m2[256], m3[256], bad[256];
  size_t l1 = 0, l2 = 0, l3 = 0, d = 0;
  uint64_t cyc_i = 0, cyc_r = 0;

  CHECK_EQ(pqcw_hs_msg_len(PQCW_PROTO_CLASSICAL, 1, PQCW_L512, PQCW_L512), 57, "CLS M1 len");
  CHECK_EQ(pqcw_hs_msg_len(PQCW_PROTO_CLASSICAL, 2, PQCW_L512, PQCW_L512), 134, "CLS M2 len");
  CHECK_EQ(pqcw_hs_msg_len(PQCW_PROTO_CLASSICAL, 3, PQCW_L512, PQCW_L512), 86, "CLS M3 len");

  init_pair(PQCW_PROTO_CLASSICAL, &pair, &pol, &hi, &hr);
  pqcw_cost_reset();

  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0042u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "CLS M1");
  CHECK_EQ(l1, 57, "CLS M1 wire bytes");
  cyc_i += pqcw_cost_take_pending();

  CHECK_EQ(pqcw_hs_input(&hr, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_SEND, "CLS M2");
  CHECK_EQ(l2, 134, "CLS M2 wire bytes");
  cyc_r += pqcw_cost_take_pending();

  CHECK_EQ(pqcw_hs_input(&hi, m2, l2, m3, sizeof(m3), &l3), PQCW_HS_SEND_DONE, "CLS M3");
  CHECK_EQ(l3, 86, "CLS M3 wire bytes");
  cyc_i += pqcw_cost_take_pending();

  CHECK_EQ(pqcw_hs_input(&hr, m3, l3, NULL, 0, &d), PQCW_HS_DONE, "CLS R done");
  cyc_r += pqcw_cost_take_pending();

  CHECK(pqcw_hs_established(&hi) && pqcw_hs_established(&hr), "CLS both established");
  CHECK(memcmp(hi.k_ir, hr.k_ir, PQCW_KEY_LEN) == 0, "CLS k_ir match");
  CHECK(memcmp(hi.k_ri, hr.k_ri, PQCW_KEY_LEN) == 0, "CLS k_ri match");
  CHECK(!is_zero(hi.k_ir, PQCW_KEY_LEN), "CLS k_ir non-zero");
  CHECK(is_zero(hi.sk_x, sizeof(hi.sk_x)), "CLS ephemeral sk_x wiped on I");
  CHECK(is_zero(hi.ss_e, sizeof(hi.ss_e)), "CLS ephemeral ss_e wiped on I");
  CHECK(is_zero(hr.ss_e, sizeof(hr.ss_e)), "CLS ephemeral ss_e wiped on R");

  /* Exact Fujii-Aranha cycle totals: 2*907240 + 496039 + 1265078 = 3,575,597. */
  CHECK_EQ(cyc_i, 3575597, "CLS initiator calibrated cycles");
  CHECK_EQ(cyc_r, 3575597, "CLS responder calibrated cycles");

  /* Attack: all-zero X25519 share in M1 must be rejected (RFC 7748 s6.1). */
  init_pair(PQCW_PROTO_CLASSICAL, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0043u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "CLS M1");
  memcpy(bad, m1, l1);
  memset(bad + 25, 0, 32);
  CHECK_EQ(pqcw_hs_input(&hr, bad, l1, m2, sizeof(m2), &l2), PQCW_HS_ERR_AUTH,
           "CLS reject all-zero pk_xI");

  /* Attack: tampered Ed25519 sig_R in M2 rejected by I. */
  init_pair(PQCW_PROTO_CLASSICAL, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0044u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "CLS M1");
  CHECK_EQ(pqcw_hs_input(&hr, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_SEND, "CLS M2");
  memcpy(bad, m2, l2);
  bad[6 + 16 + 32 + 10] ^= 0x80u; /* flip bit in sig_R */
  CHECK_EQ(pqcw_hs_input(&hi, bad, l2, m3, sizeof(m3), &l3), PQCW_HS_ERR_AUTH,
           "CLS reject tampered sig_R");

  /* Attack: tampered Ed25519 sig_I in M3 rejected by R. */
  init_pair(PQCW_PROTO_CLASSICAL, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0045u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "CLS M1");
  CHECK_EQ(pqcw_hs_input(&hr, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_SEND, "CLS M2");
  CHECK_EQ(pqcw_hs_input(&hi, m2, l2, m3, sizeof(m3), &l3), PQCW_HS_SEND_DONE, "CLS M3");
  memcpy(bad, m3, l3);
  bad[6 + 5] ^= 0x40u; /* flip bit in sig_I */
  CHECK_EQ(pqcw_hs_input(&hr, bad, l3, NULL, 0, &d), PQCW_HS_ERR_AUTH,
           "CLS reject tampered sig_I");

  /* Attack: level other than L512 rejected on start. */
  init_pair(PQCW_PROTO_CLASSICAL, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L768, 0x0046u, m1, sizeof(m1), &l1), PQCW_HS_ERR_POLICY,
           "CLS reject non-zero level");
}

/* ------------------------------------------------------------------ */
/* 6. Hybrid KEM-Auth (X25519 + ML-KEM-512) handshake tests             */
/* ------------------------------------------------------------------ */
static void test_hybrid_handshake(void) {
  pair_t pair;
  pqcw_policy_t pol;
  pqcw_hs_t hi, hr, hka;
  uint8_t m1[2048], m2[2048], m3[128], bad[2048];
  size_t l1 = 0, l2 = 0, l3 = 0, d = 0;
  uint64_t cyc_i = 0, cyc_r = 0;

  CHECK_EQ(pqcw_hs_msg_len(PQCW_PROTO_HYBRID, 1, PQCW_L512, PQCW_L512), 1625, "HYB M1 len");
  CHECK_EQ(pqcw_hs_msg_len(PQCW_PROTO_HYBRID, 2, PQCW_L512, PQCW_L512), 1606, "HYB M2 len");
  CHECK_EQ(pqcw_hs_msg_len(PQCW_PROTO_HYBRID, 3, PQCW_L512, PQCW_L512), 22, "HYB M3 len");

  init_pair(PQCW_PROTO_HYBRID, &pair, &pol, &hi, &hr);
  pqcw_cost_reset();

  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0101u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "HYB M1");
  CHECK_EQ(l1, 1625, "HYB M1 wire bytes");
  cyc_i += pqcw_cost_take_pending();

  CHECK_EQ(pqcw_hs_input(&hr, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_SEND, "HYB M2");
  CHECK_EQ(l2, 1606, "HYB M2 wire bytes");
  cyc_r += pqcw_cost_take_pending();

  CHECK_EQ(pqcw_hs_input(&hi, m2, l2, m3, sizeof(m3), &l3), PQCW_HS_SEND_DONE, "HYB M3");
  CHECK_EQ(l3, 22, "HYB M3 wire bytes");
  cyc_i += pqcw_cost_take_pending();

  CHECK_EQ(pqcw_hs_input(&hr, m3, l3, NULL, 0, &d), PQCW_HS_DONE, "HYB R done");
  cyc_r += pqcw_cost_take_pending();

  CHECK(pqcw_hs_established(&hi) && pqcw_hs_established(&hr), "HYB both established");
  CHECK(memcmp(hi.k_ir, hr.k_ir, PQCW_KEY_LEN) == 0, "HYB k_ir match");
  CHECK(memcmp(hi.k_ri, hr.k_ri, PQCW_KEY_LEN) == 0, "HYB k_ri match");
  CHECK(!is_zero(hi.k_ir, PQCW_KEY_LEN), "HYB k_ir non-zero");
  CHECK(is_zero(hi.sk_e, sizeof(hi.sk_e)), "HYB sk_e wiped on I");
  CHECK(is_zero(hi.sk_x, sizeof(hi.sk_x)), "HYB sk_x wiped on I");
  CHECK(is_zero(hi.pk_x_i, sizeof(hi.pk_x_i)), "HYB pk_x_i wiped on I");

  /* Exact calibrated cycles:
     I = KEM-Auth-512 I (1,645,492) + 2*X25519 (1,814,480) = 3,459,972
     R = KEM-Auth-512 R (1,215,930) + 2*X25519 (1,814,480) = 3,030,410 */
  CHECK_EQ(cyc_i, 3459972, "HYB initiator calibrated cycles");
  CHECK_EQ(cyc_r, 3030410, "HYB responder calibrated cycles");

  /* Attack: all-zero pk_xI in M1 rejected by R (RFC 7748 s6.1). */
  init_pair(PQCW_PROTO_HYBRID, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0102u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "HYB M1");
  memcpy(bad, m1, l1);
  memset(bad + 25 + 800, 0, 32);
  CHECK_EQ(pqcw_hs_input(&hr, bad, l1, m2, sizeof(m2), &l2), PQCW_HS_ERR_AUTH,
           "HYB reject all-zero pk_xI");

  /* Attack: tampered pk_xR in M2 rejected by I. */
  init_pair(PQCW_PROTO_HYBRID, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0103u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "HYB M1");
  CHECK_EQ(pqcw_hs_input(&hr, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_SEND, "HYB M2");
  memcpy(bad, m2, l2);
  bad[6 + 16 + 768 + 4] ^= 0x01u; /* flip bit in pk_xR */
  CHECK_EQ(pqcw_hs_input(&hi, bad, l2, m3, sizeof(m3), &l3), PQCW_HS_ERR_AUTH,
           "HYB reject tampered pk_xR");

  /* Attack: tampered ct_e in M2 rejected by I. */
  init_pair(PQCW_PROTO_HYBRID, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0104u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "HYB M1");
  CHECK_EQ(pqcw_hs_input(&hr, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_SEND, "HYB M2");
  memcpy(bad, m2, l2);
  bad[6 + 16 + 100] ^= 0x01u; /* flip bit in ct_e */
  CHECK_EQ(pqcw_hs_input(&hi, bad, l2, m3, sizeof(m3), &l3), PQCW_HS_ERR_AUTH,
           "HYB reject tampered ct_e");

  /* Attack: tampered tag_I in M3 rejected by R. */
  init_pair(PQCW_PROTO_HYBRID, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L512, 0x0105u, m1, sizeof(m1), &l1), PQCW_HS_SEND, "HYB M1");
  CHECK_EQ(pqcw_hs_input(&hr, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_SEND, "HYB M2");
  CHECK_EQ(pqcw_hs_input(&hi, m2, l2, m3, sizeof(m3), &l3), PQCW_HS_SEND_DONE, "HYB M3");
  memcpy(bad, m3, l3);
  bad[6 + 3] ^= 0x01u;
  CHECK_EQ(pqcw_hs_input(&hr, bad, l3, NULL, 0, &d), PQCW_HS_ERR_AUTH,
           "HYB reject tampered tag_I");

  /* Cross-protocol confusion: HYB_INIT fed to a KEM-Auth responder fails parse. */
  init_pair(PQCW_PROTO_KEM_AUTH, &pair, &pol, &hi, &hka);
  CHECK_EQ(pqcw_hs_input(&hka, m1, l1, m2, sizeof(m2), &l2), PQCW_HS_ERR_PARSE,
           "KEM-Auth rejects HYB_INIT");

  /* Level restriction: hybrid only supports ML-KEM-512. */
  init_pair(PQCW_PROTO_HYBRID, &pair, &pol, &hi, &hr);
  CHECK_EQ(pqcw_hs_start(&hi, PQCW_L768, 0x0106u, m1, sizeof(m1), &l1), PQCW_HS_ERR_POLICY,
           "HYB rejects ML-KEM-768");
}

int main(void) {
  static const uint8_t seed[8] = { 0x48u, 0x62u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u };
  pqcw_drbg_seed(seed, sizeof(seed));
  test_rfc7748_x25519();
  test_rfc8032_ed25519();
  test_mlkem512_kat();
  test_hybrid_combiner();
  test_classical_handshake();
  test_hybrid_handshake();
  return TEST_SUMMARY("test_classical_hybrid");
}
