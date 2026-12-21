#include "hkdf.h"

#include <string.h>

#define MAX_IOV 16

void pqcw_sha256_init(pqcw_sha256_t *s) {
  sha256_inc_init(&s->ctx);
  s->buflen = 0;
  s->live = 1;
}

void pqcw_sha256_update(pqcw_sha256_t *s, const uint8_t *in, size_t len) {
  if(s->buflen > 0) {
    size_t take = 64 - s->buflen;
    if(take > len) {
      take = len;
    }
    memcpy(s->buf + s->buflen, in, take);
    s->buflen += take;
    in += take;
    len -= take;
    if(s->buflen == 64) {
      sha256_inc_blocks(&s->ctx, s->buf, 1);
      s->buflen = 0;
    }
  }
  if(len >= 64) {
    size_t blocks = len / 64;
    sha256_inc_blocks(&s->ctx, in, blocks);
    in += blocks * 64;
    len -= blocks * 64;
  }
  if(len > 0) {
    memcpy(s->buf, in, len);
    s->buflen = len;
  }
}

void pqcw_sha256_peek(const pqcw_sha256_t *s, uint8_t out[PQCW_SHA256_LEN]) {
  sha256ctx tmp;
  sha256_inc_ctx_clone(&tmp, &s->ctx);
  sha256_inc_finalize(out, &tmp, s->buf, s->buflen); /* also releases tmp */
}

void pqcw_sha256_final(pqcw_sha256_t *s, uint8_t out[PQCW_SHA256_LEN]) {
  sha256_inc_finalize(out, &s->ctx, s->buf, s->buflen);
  s->live = 0;
  pqcw_wipe(s->buf, sizeof(s->buf));
}

void pqcw_sha256_release(pqcw_sha256_t *s) {
  if(s->live) {
    sha256_inc_ctx_release(&s->ctx);
    s->live = 0;
  }
  pqcw_wipe(s->buf, sizeof(s->buf));
}

void pqcw_sha256(uint8_t out[PQCW_SHA256_LEN], const uint8_t *in, size_t len) {
  sha256(out, in, len);
}

void pqcw_hmac_sha256(uint8_t out[PQCW_SHA256_LEN], const uint8_t *key, size_t keylen,
                      const pqcw_iov_t *parts, size_t nparts) {
  uint8_t k0[64];
  uint8_t pad[64];
  uint8_t inner[PQCW_SHA256_LEN];
  pqcw_sha256_t s;

  memset(k0, 0, sizeof(k0));
  if(keylen > 64) {
    sha256(k0, key, keylen);
  } else {
    memcpy(k0, key, keylen);
  }

  for(int i = 0; i < 64; i++) {
    pad[i] = k0[i] ^ 0x36;
  }
  pqcw_sha256_init(&s);
  pqcw_sha256_update(&s, pad, 64);
  for(size_t i = 0; i < nparts; i++) {
    pqcw_sha256_update(&s, parts[i].p, parts[i].len);
  }
  pqcw_sha256_final(&s, inner);

  for(int i = 0; i < 64; i++) {
    pad[i] = k0[i] ^ 0x5c;
  }
  pqcw_sha256_init(&s);
  pqcw_sha256_update(&s, pad, 64);
  pqcw_sha256_update(&s, inner, sizeof(inner));
  pqcw_sha256_final(&s, out);

  pqcw_wipe(k0, sizeof(k0));
  pqcw_wipe(pad, sizeof(pad));
  pqcw_wipe(inner, sizeof(inner));
}

void pqcw_hkdf_extract(uint8_t prk[PQCW_SHA256_LEN], const uint8_t *salt, size_t saltlen,
                       const pqcw_iov_t *ikm, size_t nparts) {
  static const uint8_t zero_salt[PQCW_SHA256_LEN] = { 0 };
  if(salt == NULL || saltlen == 0) {
    salt = zero_salt;
    saltlen = sizeof(zero_salt);
  }
  pqcw_hmac_sha256(prk, salt, saltlen, ikm, nparts);
}

int pqcw_hkdf_expand(uint8_t *out, size_t outlen, const uint8_t prk[PQCW_SHA256_LEN],
                     const pqcw_iov_t *info, size_t nparts) {
  uint8_t t[PQCW_SHA256_LEN];
  size_t tlen = 0;
  uint8_t ctr = 1;
  pqcw_iov_t iov[MAX_IOV + 2];

  if(outlen > 255u * PQCW_SHA256_LEN || nparts > MAX_IOV) {
    return -1;
  }
  while(outlen > 0) {
    size_t n = 0;
    iov[n].p = t;
    iov[n].len = tlen;
    n++;
    for(size_t i = 0; i < nparts; i++) {
      iov[n++] = info[i];
    }
    iov[n].p = &ctr;
    iov[n].len = 1;
    n++;
    pqcw_hmac_sha256(t, prk, PQCW_SHA256_LEN, iov, n);
    tlen = PQCW_SHA256_LEN;
    size_t take = outlen < tlen ? outlen : tlen;
    memcpy(out, t, take);
    out += take;
    outlen -= take;
    ctr++;
  }
  pqcw_wipe(t, sizeof(t));
  return 0;
}

int pqcw_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
  uint8_t d = 0;
  for(size_t i = 0; i < len; i++) {
    d |= (uint8_t)(a[i] ^ b[i]);
  }
  return d != 0;
}

void pqcw_wipe(void *p, size_t len) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while(len--) {
    *v++ = 0;
  }
}
