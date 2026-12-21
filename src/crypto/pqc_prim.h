/*
 * Level-dispatched ML-KEM (FIPS 203) and ML-DSA-44 (FIPS 204) primitives
 * backed by PQClean "clean" implementations. Every call is charged to the
 * cost model (pqc_cost.h).
 */
#ifndef PQCW_PRIM_H
#define PQCW_PRIM_H

#include <stddef.h>
#include <stdint.h>

#include "../common/pqcw.h"

#define PQCW_KEM_SS_LEN 32u
#define PQCW_KEM_PK_MAX 1568u
#define PQCW_KEM_SK_MAX 3168u
#define PQCW_KEM_CT_MAX 1568u

#define PQCW_SIG_PK_LEN 1312u
#define PQCW_SIG_SK_LEN 2560u
#define PQCW_SIG_LEN 2420u

size_t pqcw_kem_pk_len(pqcw_level_t l);
size_t pqcw_kem_sk_len(pqcw_level_t l);
size_t pqcw_kem_ct_len(pqcw_level_t l);

int pqcw_kem_keypair(pqcw_level_t l, uint8_t *pk, uint8_t *sk);
int pqcw_kem_enc(pqcw_level_t l, uint8_t *ct, uint8_t ss[PQCW_KEM_SS_LEN], const uint8_t *pk);
int pqcw_kem_dec(pqcw_level_t l, uint8_t ss[PQCW_KEM_SS_LEN], const uint8_t *ct, const uint8_t *sk);

int pqcw_sig_keypair(uint8_t pk[PQCW_SIG_PK_LEN], uint8_t sk[PQCW_SIG_SK_LEN]);
int pqcw_sig_sign(uint8_t sig[PQCW_SIG_LEN], const uint8_t *m, size_t mlen,
                  const uint8_t sk[PQCW_SIG_SK_LEN]);
int pqcw_sig_verify(const uint8_t sig[PQCW_SIG_LEN], const uint8_t *m, size_t mlen,
                    const uint8_t pk[PQCW_SIG_PK_LEN]);

/*
 * Deterministic provisioning (simulates out-of-band key distribution):
 * key pairs are derived from (label, node id, level) so that every node can
 * reconstruct the public keys of its peers. Provisioning is NOT charged to
 * the cost model and does not disturb the node's own DRBG stream.
 */
int pqcw_provision_kem(pqcw_level_t l, uint16_t node_id, uint8_t *pk, uint8_t *sk);
int pqcw_provision_sig(uint16_t node_id, uint8_t pk[PQCW_SIG_PK_LEN], uint8_t sk[PQCW_SIG_SK_LEN]);

#endif /* PQCW_PRIM_H */
