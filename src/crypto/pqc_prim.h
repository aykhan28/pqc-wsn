/*
 * Level-dispatched ML-KEM (FIPS 203), ML-DSA-44 (FIPS 204), X25519 (RFC 7748),
 * and Ed25519 (RFC 8032) primitives backed by PQClean "clean" and Monocypher
 * 4.0.3 implementations. Every call is charged to the cost model (pqc_cost.h).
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

#define PQCW_X25519_PK_LEN 32u
#define PQCW_X25519_SK_LEN 32u
#define PQCW_X25519_SS_LEN 32u

#define PQCW_ED25519_PK_LEN 32u
#define PQCW_ED25519_SK_LEN 64u /* Monocypher expanded key (seed || pk) */
#define PQCW_ED25519_SIG_LEN 64u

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

/* X25519 (RFC 7748); pqcw_x25519_dh rejects the all-zero output (RFC 7748 s6.1). */
int pqcw_x25519_keypair(uint8_t pk[PQCW_X25519_PK_LEN], uint8_t sk[PQCW_X25519_SK_LEN]);
int pqcw_x25519_dh(uint8_t ss[PQCW_X25519_SS_LEN], const uint8_t sk[PQCW_X25519_SK_LEN],
                   const uint8_t peer_pk[PQCW_X25519_PK_LEN]);

/* Ed25519 (RFC 8032 PureEdDSA via Monocypher SHA-512 optional module). */
int pqcw_ed25519_keypair(uint8_t pk[PQCW_ED25519_PK_LEN], uint8_t sk[PQCW_ED25519_SK_LEN]);
int pqcw_ed25519_sign(uint8_t sig[PQCW_ED25519_SIG_LEN], const uint8_t *m, size_t mlen,
                      const uint8_t sk[PQCW_ED25519_SK_LEN]);
int pqcw_ed25519_verify(const uint8_t sig[PQCW_ED25519_SIG_LEN], const uint8_t *m, size_t mlen,
                        const uint8_t pk[PQCW_ED25519_PK_LEN]);

/* Non-standard X-Wing-style QSF combiner (docs/ARCHITECTURE.md, 1.7.2):
   ss_e = SHA3-256(ss_pq || ss_x || pk_x_r || pk_x_i || "KAW1-HYB"). */
void pqcw_hybrid_combine(uint8_t ss_e[PQCW_KEM_SS_LEN],
                         const uint8_t ss_pq[PQCW_KEM_SS_LEN],
                         const uint8_t ss_x[PQCW_X25519_SS_LEN],
                         const uint8_t pk_x_r[PQCW_X25519_PK_LEN],
                         const uint8_t pk_x_i[PQCW_X25519_PK_LEN]);

/*
 * Deterministic provisioning (simulates out-of-band key distribution):
 * key pairs are derived from (label, node id, level) so that every node can
 * reconstruct the public keys of its peers. Provisioning is NOT charged to
 * the cost model and does not disturb the node's own DRBG stream.
 */
int pqcw_provision_kem(pqcw_level_t l, uint16_t node_id, uint8_t *pk, uint8_t *sk);
int pqcw_provision_sig(uint16_t node_id, uint8_t pk[PQCW_SIG_PK_LEN], uint8_t sk[PQCW_SIG_SK_LEN]);
int pqcw_provision_ed25519(uint16_t node_id, uint8_t pk[PQCW_ED25519_PK_LEN],
                           uint8_t sk[PQCW_ED25519_SK_LEN]);

#endif /* PQCW_PRIM_H */
