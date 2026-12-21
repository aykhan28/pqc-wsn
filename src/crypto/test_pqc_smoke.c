/*
 * PQC smoke test (host build).
 *
 * Verifies, against the PQClean "clean" reference implementations under
 * third_party/pqclean, that:
 *   - ML-KEM-512/768/1024 KeyGen/Encaps/Decaps run, the object sizes match
 *     FIPS 203 (pk 800/1184/1568 B, ct 768/1088/1568 B, ss 32 B), the
 *     decapsulated shared secret equals the encapsulated one, and a single-bit
 *     ciphertext modification yields a different secret (implicit rejection);
 *   - ML-DSA-44 KeyGen/Sign/Verify run with FIPS 204 sizes (pk 1312 B,
 *     sig 2420 B) and a modified message is rejected (Baseline (a) signature).
 *
 * Exit status is 0 only if every check passes.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../third_party/pqclean/crypto_kem/ml-kem-512/clean/api.h"
#include "../../third_party/pqclean/crypto_kem/ml-kem-768/clean/api.h"
#include "../../third_party/pqclean/crypto_kem/ml-kem-1024/clean/api.h"
#include "../../third_party/pqclean/crypto_sign/ml-dsa-44/clean/api.h"

static int failures;

#define CHECK(cond, what)                                                   \
  do {                                                                      \
    if (!(cond)) {                                                          \
      printf("  FAIL: %s\n", what);                                         \
      failures++;                                                           \
    }                                                                       \
  } while (0)

/*
 * Instantiates one KEM test function per parameter set. PQClean namespaces
 * every symbol (e.g. PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair), so all
 * three parameter sets link into a single binary.
 */
#define DEFINE_KEM_TEST(NS, NAME, EXP_PK, EXP_CT)                           \
  static void test_##NS(void) {                                             \
    static uint8_t pk[PQCLEAN_##NS##_CLEAN_CRYPTO_PUBLICKEYBYTES];          \
    static uint8_t sk[PQCLEAN_##NS##_CLEAN_CRYPTO_SECRETKEYBYTES];          \
    static uint8_t ct[PQCLEAN_##NS##_CLEAN_CRYPTO_CIPHERTEXTBYTES];         \
    uint8_t ss_enc[PQCLEAN_##NS##_CLEAN_CRYPTO_BYTES];                      \
    uint8_t ss_dec[PQCLEAN_##NS##_CLEAN_CRYPTO_BYTES];                      \
    int before = failures;                                                  \
    CHECK(sizeof(pk) == (EXP_PK), NAME " public key size");                 \
    CHECK(sizeof(ct) == (EXP_CT), NAME " ciphertext size");                 \
    CHECK(sizeof(ss_enc) == 32, NAME " shared secret size");                \
    CHECK(PQCLEAN_##NS##_CLEAN_crypto_kem_keypair(pk, sk) == 0,             \
          NAME " keypair");                                                 \
    CHECK(PQCLEAN_##NS##_CLEAN_crypto_kem_enc(ct, ss_enc, pk) == 0,         \
          NAME " encaps");                                                  \
    CHECK(PQCLEAN_##NS##_CLEAN_crypto_kem_dec(ss_dec, ct, sk) == 0,         \
          NAME " decaps");                                                  \
    CHECK(memcmp(ss_enc, ss_dec, sizeof(ss_enc)) == 0,                      \
          NAME " shared secret match");                                     \
    ct[0] ^= 0x01;                                                          \
    PQCLEAN_##NS##_CLEAN_crypto_kem_dec(ss_dec, ct, sk);                    \
    CHECK(memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0,                      \
          NAME " implicit rejection on modified ciphertext");               \
    printf("%-12s pk=%5zu B  sk=%5zu B  ct=%5zu B  ss=%2zu B  %s\n", NAME,  \
           sizeof(pk), sizeof(sk), sizeof(ct), sizeof(ss_enc),              \
           failures == before ? "PASS" : "FAIL");                           \
  }

DEFINE_KEM_TEST(MLKEM512, "ML-KEM-512", 800, 768)
DEFINE_KEM_TEST(MLKEM768, "ML-KEM-768", 1184, 1088)
DEFINE_KEM_TEST(MLKEM1024, "ML-KEM-1024", 1568, 1568)

static void test_mldsa44(void) {
  static uint8_t pk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];
  static uint8_t sk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES];
  static uint8_t sig[PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES];
  uint8_t msg[64];
  size_t siglen = 0;
  int before = failures;

  memset(msg, 0xA5, sizeof(msg));
  CHECK(sizeof(pk) == 1312, "ML-DSA-44 public key size");
  CHECK(sizeof(sig) == 2420, "ML-DSA-44 signature size");
  CHECK(PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk) == 0,
        "ML-DSA-44 keypair");
  CHECK(PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, msg,
                                                    sizeof(msg), sk) == 0,
        "ML-DSA-44 sign");
  CHECK(siglen == sizeof(sig), "ML-DSA-44 produced signature length");
  CHECK(PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, msg,
                                                 sizeof(msg), pk) == 0,
        "ML-DSA-44 verify");
  msg[0] ^= 0x01;
  CHECK(PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, msg,
                                                 sizeof(msg), pk) != 0,
        "ML-DSA-44 rejects modified message");
  printf("%-12s pk=%5zu B  sk=%5zu B  sig=%4zu B          %s\n", "ML-DSA-44",
         sizeof(pk), sizeof(sk), siglen, failures == before ? "PASS" : "FAIL");
}

int main(void) {
  test_MLKEM512();
  test_MLKEM768();
  test_MLKEM1024();
  test_mldsa44();
  printf("RESULT: %s (%d failed checks)\n", failures ? "FAIL" : "PASS",
         failures);
  return failures ? 1 : 0;
}
