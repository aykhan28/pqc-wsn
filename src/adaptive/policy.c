#include "policy.h"

#include "../crypto/hkdf.h"

int pqcw_policy_validate(const pqcw_policy_t *p) {
  if(!PQCW_LEVEL_VALID(p->floor) || !PQCW_LEVEL_VALID(p->target) ||
     !PQCW_LEVEL_VALID(p->static_level) || p->floor > p->target) {
    return -1;
  }
  if(p->t_rk_min_s == 0 || p->t_rk_min_s > p->t_rk_max_s || p->dc_max_pm > 1000 ||
     p->beta_pm > 1000 || p->hyst == 0 || p->rate_max == 0) {
    return -1;
  }
  return 0;
}

void pqcw_policy_serialize(const pqcw_policy_t *p, uint8_t out[PQCW_POLICY_LEN]) {
  pqcw_put16(out + 0, p->epoch);
  out[2] = p->floor;
  out[3] = p->target;
  out[4] = p->static_level;
  out[5] = p->hyst;
  pqcw_put16(out + 6, p->dc_max_pm);
  pqcw_put16(out + 8, p->beta_pm);
  pqcw_put16(out + 10, p->t_rk_min_s);
  pqcw_put16(out + 12, p->t_rk_max_s);
  out[14] = p->rate_max;
  out[15] = 0;
}

int pqcw_policy_parse(const uint8_t in[PQCW_POLICY_LEN], pqcw_policy_t *p) {
  p->epoch = pqcw_get16(in + 0);
  p->floor = in[2];
  p->target = in[3];
  p->static_level = in[4];
  p->hyst = in[5];
  p->dc_max_pm = pqcw_get16(in + 6);
  p->beta_pm = pqcw_get16(in + 8);
  p->t_rk_min_s = pqcw_get16(in + 10);
  p->t_rk_max_s = pqcw_get16(in + 12);
  p->rate_max = in[14];
  p->reserved = 0;
  return in[15] == 0 ? pqcw_policy_validate(p) : -1;
}

void pqcw_policy_digest(const pqcw_policy_t *p, uint8_t out[PQCW_HASH_LEN]) {
  uint8_t ser[PQCW_POLICY_LEN];
  pqcw_policy_serialize(p, ser);
  pqcw_sha256(out, ser, sizeof(ser));
}

uint8_t pqcw_policy_offer(const pqcw_policy_t *p) {
  uint8_t m = 0;
  for(unsigned l = p->floor; l <= p->target && l < PQCW_LEVEL_COUNT; l++) {
    m |= PQCW_LEVEL_BIT(l);
  }
  return m;
}

void pqcw_policy_default(pqcw_policy_t *p) {
  p->epoch = 1;
  p->floor = PQCW_L512;
  p->target = PQCW_L1024;
  p->static_level = PQCW_L512;
  p->hyst = 3;
  p->dc_max_pm = 50;  /* 5 % */
  p->beta_pm = 200;   /* 20 % of sustainable power */
  p->t_rk_min_s = 600;
  p->t_rk_max_s = 3600;
  p->rate_max = 2;
  p->reserved = 0;
}
