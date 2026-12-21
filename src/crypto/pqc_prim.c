#include "pqc_prim.h"

#include <string.h>

#include "crypto_kem/ml-kem-1024/clean/api.h"
#include "crypto_kem/ml-kem-512/clean/api.h"
#include "crypto_kem/ml-kem-768/clean/api.h"
#include "crypto_sign/ml-dsa-44/clean/api.h"
#include "drbg.h"
#include "fips202.h"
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
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk, sk); break;
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk); break;
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(pk, sk); break;
  default: return -1;
  }
  pqcw_cost_charge(PQCW_OP_KEM_KEYGEN, l);
  return r;
}

int pqcw_kem_enc(pqcw_level_t l, uint8_t *ct, uint8_t ss[PQCW_KEM_SS_LEN], const uint8_t *pk) {
  int r;
  switch(l) {
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(ct, ss, pk); break;
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk); break;
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(ct, ss, pk); break;
  default: return -1;
  }
  pqcw_cost_charge(PQCW_OP_KEM_ENCAPS, l);
  return r;
}

int pqcw_kem_dec(pqcw_level_t l, uint8_t ss[PQCW_KEM_SS_LEN], const uint8_t *ct, const uint8_t *sk) {
  int r;
  switch(l) {
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss, ct, sk); break;
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk); break;
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(ss, ct, sk); break;
  default: return -1;
  }
  pqcw_cost_charge(PQCW_OP_KEM_DECAPS, l);
  return r;
}

int pqcw_sig_keypair(uint8_t pk[PQCW_SIG_PK_LEN], uint8_t sk[PQCW_SIG_SK_LEN]) {
  int r = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
  pqcw_cost_charge(PQCW_OP_SIG_KEYGEN, PQCW_L512);
  return r;
}

int pqcw_sig_sign(uint8_t sig[PQCW_SIG_LEN], const uint8_t *m, size_t mlen,
                  const uint8_t sk[PQCW_SIG_SK_LEN]) {
  size_t siglen = 0;
  int r = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, m, mlen, sk);
  pqcw_cost_charge(PQCW_OP_SIG_SIGN, PQCW_L512);
  return (r == 0 && siglen == PQCW_SIG_LEN) ? 0 : -1;
}

int pqcw_sig_verify(const uint8_t sig[PQCW_SIG_LEN], const uint8_t *m, size_t mlen,
                    const uint8_t pk[PQCW_SIG_PK_LEN]) {
  int r = PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, PQCW_SIG_LEN, m, mlen, pk);
  pqcw_cost_charge(PQCW_OP_SIG_VERIFY, PQCW_L512);
  return r;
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
  case PQCW_L512: r = PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(pk, sk, coins); break;
  case PQCW_L768: r = PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(pk, sk, coins); break;
  case PQCW_L1024: r = PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand(pk, sk, coins); break;
  default: r = -1; break;
  }
  memset(coins, 0, sizeof(coins));
  return r;
}

int pqcw_provision_sig(uint16_t node_id, uint8_t pk[PQCW_SIG_PK_LEN], uint8_t sk[PQCW_SIG_SK_LEN]) {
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
}
