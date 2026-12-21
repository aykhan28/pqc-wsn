/*
 * Streaming SHA-256, HMAC-SHA-256 and HKDF-SHA-256 (RFC 2104, RFC 5869)
 * on top of PQClean's block-incremental SHA-256.
 */
#ifndef PQCW_HKDF_H
#define PQCW_HKDF_H

#include <stddef.h>
#include <stdint.h>

#include "sha2.h"

#define PQCW_SHA256_LEN 32u

/* Byte-granular SHA-256 stream (buffers partial 64-byte blocks). */
typedef struct {
  sha256ctx ctx;
  uint8_t buf[64];
  size_t buflen;
  int live;
} pqcw_sha256_t;

void pqcw_sha256_init(pqcw_sha256_t *s);
void pqcw_sha256_update(pqcw_sha256_t *s, const uint8_t *in, size_t len);
/* Writes the digest of everything absorbed so far WITHOUT consuming s. */
void pqcw_sha256_peek(const pqcw_sha256_t *s, uint8_t out[PQCW_SHA256_LEN]);
/* Writes the digest and releases s. */
void pqcw_sha256_final(pqcw_sha256_t *s, uint8_t out[PQCW_SHA256_LEN]);
void pqcw_sha256_release(pqcw_sha256_t *s);

/* One-shot helpers. */
void pqcw_sha256(uint8_t out[PQCW_SHA256_LEN], const uint8_t *in, size_t len);

/* HMAC-SHA-256 over the concatenation of up to n (pointer, length) parts. */
typedef struct {
  const uint8_t *p;
  size_t len;
} pqcw_iov_t;

void pqcw_hmac_sha256(uint8_t out[PQCW_SHA256_LEN], const uint8_t *key, size_t keylen,
                      const pqcw_iov_t *parts, size_t nparts);

/* HKDF-Extract(salt, IKM) where IKM is the concatenation of the parts. */
void pqcw_hkdf_extract(uint8_t prk[PQCW_SHA256_LEN], const uint8_t *salt, size_t saltlen,
                       const pqcw_iov_t *ikm, size_t nparts);

/* HKDF-Expand(PRK, info, L) where info is the concatenation of the parts. L <= 255*32. */
int pqcw_hkdf_expand(uint8_t *out, size_t outlen, const uint8_t prk[PQCW_SHA256_LEN],
                     const pqcw_iov_t *info, size_t nparts);

/* Constant-time comparison; returns 0 iff equal. */
int pqcw_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

/* Best-effort secure wipe. */
void pqcw_wipe(void *p, size_t len);

#endif /* PQCW_HKDF_H */
