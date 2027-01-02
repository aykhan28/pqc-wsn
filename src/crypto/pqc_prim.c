#include "pqc_prim.h"

#include <string.h>

#ifndef PQCW_ENABLE_MLKEM512
#define PQCW_ENABLE_MLKEM512 1
#endif
#ifndef PQCW_ENABLE_MLKEM768
#define PQCW_ENABLE_MLKEM768 1
#endif
#ifndef PQCW_ENABLE_MLKEM1024
#define PQCW_ENABLE_MLKEM1024 1
#endif
#ifndef PQCW_ENABLE_MLDSA44
#define PQCW_ENABLE_MLDSA44 1
#endif
#ifndef PQCW_ENABLE_X25519
#define PQCW_ENABLE_X25519 1
#endif
#ifndef PQCW_ENABLE_ED25519
#define PQCW_ENABLE_ED25519 1
#endif

#if PQCW_ENABLE_MLKEM1024
#include "crypto_kem/ml-kem-1024/clean/api.h"
#endif
#if PQCW_ENABLE_MLKEM512
#include "crypto_kem/ml-kem-512/clean/api.h"
#endif
#if PQCW_ENABLE_MLKEM768
#include "crypto_kem/ml-kem-768/clean/api.h"
#endif
#if PQCW_ENABLE_MLDSA44
#include "crypto_sign/ml-dsa-44/clean/api.h"
#endif
#include "drbg.h"
#include "fips202.h"
#include "hkdf.h"
#if PQCW_ENABLE_ED25519
#include "monocypher-ed25519.h"
#endif
#if PQCW_ENABLE_X25519 || PQCW_ENABLE_ED25519
#include "monocypher.h"
#endif
#include "pqc_cost.h"

/* Not exported by PQClean's api.h, but part of every ML-KEM "clean" kem.h. */
int PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);

static const uint16_t pk_len[PQCW_LEVEL_COUNT] = { 800, 1184, 1568 };
static const uint16_t sk_len[PQCW_LEVEL_COUNT] = { 1632, 2400, 3168 };
static const uint16_t ct_len[PQCW_LEVEL_COUNT] = { 768, 1088, 1568 };

size_t pqcw_kem_pk_len(pqcw_level_t l) { return PQCW_LEVEL_VALID(l) ? pk_len[l] : 0; }
size_t pqcw_kem_sk_len(pqcw_level_t l) { return PQCW_LEVEL_VALID(l) ? sk_len[l] : 0; }
size_t pqcw_kem_ct_len(pqcw_level_t l) { return PQCW_LEVEL_VALID(l) ? ct_len[l] : 0; }

int pqcw_kem_keypair(pqcw_level_t l, uint8_t *pk, uint8_t *sk) {
  int r;
  switch(l) {
#if PQCW_ENABLE_MLKEM512
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk, sk); break;
#endif
#if PQCW_ENABLE_MLKEM768
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk); break;
#endif
#if PQCW_ENABLE_MLKEM1024
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(pk, sk); break;
#endif
  default: (void)pk; (void)sk; return -1;
  }
  pqcw_cost_charge(PQCW_OP_KEM_KEYGEN, l);
  return r;
}

int pqcw_kem_enc(pqcw_level_t l, uint8_t *ct, uint8_t ss[PQCW_KEM_SS_LEN], const uint8_t *pk) {
  int r;
  switch(l) {
#if PQCW_ENABLE_MLKEM512
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(ct, ss, pk); break;
#endif
#if PQCW_ENABLE_MLKEM768
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk); break;
#endif
#if PQCW_ENABLE_MLKEM1024
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(ct, ss, pk); break;
#endif
  default: (void)ct; (void)ss; (void)pk; return -1;
  }
  pqcw_cost_charge(PQCW_OP_KEM_ENCAPS, l);
  return r;
}

int pqcw_kem_dec(pqcw_level_t l, uint8_t ss[PQCW_KEM_SS_LEN], const uint8_t *ct, const uint8_t *sk) {
  int r;
  switch(l) {
#if PQCW_ENABLE_MLKEM512
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss, ct, sk); break;
#endif
#if PQCW_ENABLE_MLKEM768
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk); break;
#endif
#if PQCW_ENABLE_MLKEM1024
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(ss, ct, sk); break;
#endif
  default: (void)ss; (void)ct; (void)sk; return -1;
  }
  pqcw_cost_charge(PQCW_OP_KEM_DECAPS, l);
  return r;
}

int pqcw_sig_keypair(uint8_t pk[PQCW_SIG_PK_LEN], uint8_t sk[PQCW_SIG_SK_LEN]) {
#if PQCW_ENABLE_MLDSA44
  int r = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
  pqcw_cost_charge(PQCW_OP_SIG_KEYGEN, PQCW_L512);
  return r;
#else
  (void)pk; (void)sk;
  return -1;
#endif
}

int pqcw_sig_sign(uint8_t sig[PQCW_SIG_LEN], const uint8_t *m, size_t mlen,
                  const uint8_t sk[PQCW_SIG_SK_LEN]) {
#if PQCW_ENABLE_MLDSA44
  size_t siglen = 0;
  int r = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, m, mlen, sk);
  pqcw_cost_charge(PQCW_OP_SIG_SIGN, PQCW_L512);
  return (r == 0 && siglen == PQCW_SIG_LEN) ? 0 : -1;
#else
  (void)sig; (void)m; (void)mlen; (void)sk;
  return -1;
#endif
}

int pqcw_sig_verify(const uint8_t sig[PQCW_SIG_LEN], const uint8_t *m, size_t mlen,
                    const uint8_t pk[PQCW_SIG_PK_LEN]) {
#if PQCW_ENABLE_MLDSA44
  int r = PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, PQCW_SIG_LEN, m, mlen, pk);
  pqcw_cost_charge(PQCW_OP_SIG_VERIFY, PQCW_L512);
  return r;
#else
  (void)sig; (void)m; (void)mlen; (void)pk;
  return -1;
#endif
}

int pqcw_x25519_keypair(uint8_t pk[PQCW_X25519_PK_LEN], uint8_t sk[PQCW_X25519_SK_LEN]) {
#if PQCW_ENABLE_X25519
  PQCLEAN_randombytes(sk, PQCW_X25519_SK_LEN);
  crypto_x25519_public_key(pk, sk);
  pqcw_cost_charge(PQCW_OP_X25519_KEYGEN, PQCW_L512);
  return 0;
#else
  (void)pk; (void)sk;
  return -1;
#endif
}

int pqcw_x25519_dh(uint8_t ss[PQCW_X25519_SS_LEN], const uint8_t sk[PQCW_X25519_SK_LEN],
                   const uint8_t peer_pk[PQCW_X25519_PK_LEN]) {
#if PQCW_ENABLE_X25519
  static const uint8_t zero[PQCW_X25519_SS_LEN] = { 0 };
  crypto_x25519(ss, sk, peer_pk);
  pqcw_cost_charge(PQCW_OP_X25519_DH, PQCW_L512);
  /* RFC 7748 Section 6.1: constant-time rejection of the all-zero output. */
  if(crypto_verify32(ss, zero) == 0) {
    pqcw_wipe(ss, PQCW_X25519_SS_LEN);
    return -1;
  }
  return 0;
#else
  (void)ss; (void)sk; (void)peer_pk;
  return -1;
#endif
}

int pqcw_ed25519_keypair(uint8_t pk[PQCW_ED25519_PK_LEN], uint8_t sk[PQCW_ED25519_SK_LEN]) {
#if PQCW_ENABLE_ED25519
  uint8_t seed[32];
  PQCLEAN_randombytes(seed, sizeof(seed));
  crypto_ed25519_key_pair(sk, pk, seed);
  pqcw_cost_charge(PQCW_OP_ED25519_KEYGEN, PQCW_L512);
  return 0;
#else
  (void)pk; (void)sk;
  return -1;
#endif
}

int pqcw_ed25519_sign(uint8_t sig[PQCW_ED25519_SIG_LEN], const uint8_t *m, size_t mlen,
                      const uint8_t sk[PQCW_ED25519_SK_LEN]) {
#if PQCW_ENABLE_ED25519
  crypto_ed25519_sign(sig, sk, m, mlen);
  pqcw_cost_charge(PQCW_OP_ED25519_SIGN, PQCW_L512);
  return 0;
#else
  (void)sig; (void)m; (void)mlen; (void)sk;
  return -1;
#endif
}

int pqcw_ed25519_verify(const uint8_t sig[PQCW_ED25519_SIG_LEN], const uint8_t *m, size_t mlen,
                        const uint8_t pk[PQCW_ED25519_PK_LEN]) {
#if PQCW_ENABLE_ED25519
  int r = crypto_ed25519_check(sig, pk, m, mlen);
  pqcw_cost_charge(PQCW_OP_ED25519_VERIFY, PQCW_L512);
  return r == 0 ? 0 : -1;
#else
  (void)sig; (void)m; (void)mlen; (void)pk;
  return -1;
#endif
}

void pqcw_hybrid_combine(uint8_t ss_e[PQCW_KEM_SS_LEN],
                         const uint8_t ss_pq[PQCW_KEM_SS_LEN],
                         const uint8_t ss_x[PQCW_X25519_SS_LEN],
                         const uint8_t pk_x_r[PQCW_X25519_PK_LEN],
                         const uint8_t pk_x_i[PQCW_X25519_PK_LEN]) {
  static const uint8_t label[8] = { 'K', 'A', 'W', '1', '-', 'H', 'Y', 'B' };
  uint8_t buf[4u * 32u + 8u];
  memcpy(buf, ss_pq, 32u);
  memcpy(buf + 32u, ss_x, 32u);
  memcpy(buf + 64u, pk_x_r, 32u);
  memcpy(buf + 96u, pk_x_i, 32u);
  memcpy(buf + 128u, label, sizeof(label));
  sha3_256(ss_e, buf, sizeof(buf));
  pqcw_wipe(buf, sizeof(buf));
}

/* coins = SHAKE256(label || node_id || level, n) */
static void provisioning_coins(uint8_t *out, size_t n, const char *label, uint16_t node_id,
                               uint8_t level) {
  uint8_t in[32];
  size_t len = strlen(label);
  memcpy(in, label, len);
  in[len++] = (uint8_t)(node_id >> 8);
  in[len++] = (uint8_t)node_id;
  in[len++] = level;
  shake256(out, n, in, len);
}

int pqcw_provision_kem(pqcw_level_t l, uint16_t node_id, uint8_t *pk, uint8_t *sk) {
  uint8_t coins[64];
  int r;
  provisioning_coins(coins, sizeof(coins), "pqcw-prov-kem", node_id, (uint8_t)l);
  switch(l) {
#if PQCW_ENABLE_MLKEM512
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, coins); break;
#endif
#if PQCW_ENABLE_MLKEM768
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(pk, sk, coins); break;
#endif
#if PQCW_ENABLE_MLKEM1024
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand(pk, sk, coins); break;
#endif
  default: (void)pk; (void)sk; r = -1; break;
  }
  memset(coins, 0, sizeof(coins));
  return r;
}

int pqcw_provision_sig(uint16_t node_id, uint8_t pk[PQCW_SIG_PK_LEN], uint8_t sk[PQCW_SIG_SK_LEN]) {
#if PQCW_ENABLE_MLDSA44
  pqcw_drbg_t saved;
  uint8_t seed[32];
  int r;
  provisioning_coins(seed, sizeof(seed), "pqcw-prov-sig", node_id, 0);
  pqcw_drbg_save(&saved);
  pqcw_drbg_seed(seed, sizeof(seed));
  r = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
  pqcw_drbg_restore(&saved);
  memset(seed, 0, sizeof(seed));
  return r;
#else
  (void)node_id; (void)pk; (void)sk;
  return -1;
#endif
}

int pqcw_provision_ed25519(uint16_t node_id, uint8_t pk[PQCW_ED25519_PK_LEN],
                           uint8_t sk[PQCW_ED25519_SK_LEN]) {
#if PQCW_ENABLE_ED25519
  uint8_t seed[32];
  provisioning_coins(seed, sizeof(seed), "pqcw-prov-ed25519", node_id, 0);
  /* crypto_ed25519_key_pair wipes seed internally. */
  crypto_ed25519_key_pair(sk, pk, seed);
  return 0;
#else
  (void)node_id; (void)pk; (void)sk;
  return -1;
#endif
}
