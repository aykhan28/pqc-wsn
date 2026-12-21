#include "controller.h"

#include <string.h>

#include "../crypto/handshake.h"
#include "../crypto/pqc_cost.h"
#include "../transport/pqfrag.h"

void pqcw_ctrl_model_default(pqcw_ctrl_model_t *m) {
  /* Reference target: Cortex-M4F @ 64 MHz with an IEEE 802.15.4 radio at 3 V.
     Power figures are configuration parameters (docs/ARCHITECTURE.md, 2.5). */
  m->f_cpu_hz = 64000000u;
  m->eps_pm = 0;
  m->p_cpu_uw = 10000u;    /* ~3.3 mA active at 3 V */
  m->e_frame_uj = 80u;     /* 127-byte frame TX + ACK RX */
  m->t_frame_us = 5600u;   /* airtime + turnaround + ACK + mean CSMA backoff */
  m->avail = 104u;         /* 127 - FCS - MAC header with long addresses */
  m->hc = 40u;             /* compressed IPv6/RPL/UDP header reserve */
  m->rssi_weak_dbm = -85;
}

static uint8_t clamp_level(const pqcw_policy_t *p, uint8_t l) {
  if(l < p->floor) {
    return p->floor;
  }
  if(l > p->target) {
    return p->target;
  }
  return l;
}

int pqcw_ctrl_init(pqcw_ctrl_t *c, const pqcw_policy_t *p, const pqcw_ctrl_model_t *m) {
  memset(c, 0, sizeof(*c));
  if(pqcw_policy_validate(p) != 0) {
    return -1;
  }
  c->policy = *p;
  if(m) {
    c->model = *m;
  } else {
    pqcw_ctrl_model_default(&c->model);
  }
  c->level = p->target;
  return 0;
}

int pqcw_ctrl_policy_update(pqcw_ctrl_t *c, const pqcw_policy_t *p) {
  if(pqcw_policy_validate(p) != 0 || p->epoch <= c->policy.epoch) {
    return -1; /* I4: stale or replayed policy */
  }
  c->policy = *p;
  c->level = clamp_level(&c->policy, c->level);
  c->lower_streak = 0;
  return 0;
}

uint8_t pqcw_ctrl_k(const pqcw_ctrl_t *c, uint16_t etx_x128, int16_t rssi_dbm) {
  uint8_t k;
  if(etx_x128 < 192) {        /* < 1.5 */
    k = 4;
  } else if(etx_x128 < 256) { /* < 2.0 */
    k = 3;
  } else if(etx_x128 < 384) { /* < 3.0 */
    k = 2;
  } else {
    k = 1;
  }
  if(rssi_dbm < c->model.rssi_weak_dbm && k > 1) {
    k--;
  }
  return k;
}

uint32_t pqcw_ctrl_predict_uj(const pqcw_ctrl_t *c, pqcw_level_t level, uint8_t k,
                              uint16_t etx_x128) {
  pqcw_level_t ls = (pqcw_level_t)c->policy.static_level;
  uint64_t cycles = (uint64_t)pqcw_cost_cycles(PQCW_OP_KEM_KEYGEN, level) +
                    pqcw_cost_cycles(PQCW_OP_KEM_DECAPS, level) +
                    pqcw_cost_cycles(PQCW_OP_KEM_ENCAPS, ls) +
                    pqcw_cost_cycles(PQCW_OP_KEM_DECAPS, ls);
  uint64_t us = pqcw_cost_cycles_to_us(cycles, c->model.f_cpu_hz, c->model.eps_pm);
  uint64_t e_cpu = us * c->model.p_cpu_uw / 1000000u;
  uint16_t bp = pqf_block_payload(k, c->model.avail, c->model.hc);
  uint64_t frames = 0;
  for(int m = 1; m <= 3; m++) {
    size_t len = pqcw_hs_msg_len(PQCW_PROTO_KEM_AUTH, m, level, ls);
    frames += (uint64_t)((len + bp - 1) / bp) * k;
  }
  uint64_t e_radio = frames * etx_x128 * c->model.e_frame_uj / PQCW_ETX_DIVISOR;
  uint64_t e = e_cpu + e_radio;
  return e > UINT32_MAX ? UINT32_MAX : (uint32_t)e;
}

/* Radio duty cycle (permille) added by one handshake every t_rk seconds. */
static uint32_t hs_dc_pm(const pqcw_ctrl_t *c, pqcw_level_t level, uint8_t k, uint16_t etx,
                         uint32_t t_rk_s) {
  pqcw_level_t ls = (pqcw_level_t)c->policy.static_level;
  uint16_t bp = pqf_block_payload(k, c->model.avail, c->model.hc);
  uint64_t frames = 0;
  for(int m = 1; m <= 3; m++) {
    size_t len = pqcw_hs_msg_len(PQCW_PROTO_KEM_AUTH, m, level, ls);
    frames += (uint64_t)((len + bp - 1) / bp) * k;
  }
  uint64_t busy_us = frames * etx * c->model.t_frame_us / PQCW_ETX_DIVISOR;
  return (uint32_t)(busy_us * 1000u / ((uint64_t)t_rk_s * 1000000u));
}

void pqcw_ctrl_decide(pqcw_ctrl_t *c, const pqcw_ctrl_in_t *in, pqcw_ctrl_out_t *out) {
  const pqcw_policy_t *p = &c->policy;
  uint16_t etx = in->etx_x128 < PQCW_ETX_DIVISOR ? PQCW_ETX_DIVISOR : in->etx_x128;
  uint8_t k = pqcw_ctrl_k(c, etx, in->rssi_dbm);
  uint32_t t_rk = p->t_rk_min_s;
  uint64_t p_avail_uw = in->t_life_rem_s ? (uint64_t)in->e_rem_mj * 1000u / in->t_life_rem_s : 0;
  uint64_t budget_uw = p_avail_uw * p->beta_pm / 1000u;
  uint8_t best = PQCW_LEVEL_NONE;

  for(int l = p->target; l >= (int)p->floor; l--) {
    uint64_t e = pqcw_ctrl_predict_uj(c, (pqcw_level_t)l, k, etx);
    uint64_t dc = (uint64_t)in->dc_pm + hs_dc_pm(c, (pqcw_level_t)l, k, etx, t_rk);
    if(e <= budget_uw * t_rk && dc <= p->dc_max_pm) {
      best = (uint8_t)l;
      break;
    }
  }
  if(best == PQCW_LEVEL_NONE) {
    /* Even the floor does not fit at T_rk_min: keep the floor, stretch T_rk. */
    uint64_t e = pqcw_ctrl_predict_uj(c, (pqcw_level_t)p->floor, k, etx);
    best = p->floor;
    t_rk = p->t_rk_max_s;
    if(budget_uw > 0) {
      uint64_t need = (e + budget_uw - 1) / budget_uw;
      if(need < p->t_rk_min_s) {
        need = p->t_rk_min_s;
      }
      if(need < t_rk) {
        t_rk = (uint32_t)need;
      }
    }
  }

  /* I2: hysteresis. */
  if(!c->initialized) {
    c->level = best;
    c->initialized = 1;
  } else if(best > c->level) {
    c->level = best;
    c->lower_streak = 0;
  } else if(best < c->level) {
    if(++c->lower_streak >= p->hyst) {
      c->level--;
      c->lower_streak = 0;
    }
  } else {
    c->lower_streak = 0;
  }
  c->level = clamp_level(p, c->level); /* I1 */
  c->decisions++;

  out->level = c->level;
  out->k = k;
  out->t_rk_s = t_rk;
  out->e_hs_uj = pqcw_ctrl_predict_uj(c, (pqcw_level_t)c->level, k, etx);
}

uint8_t pqcw_ctrl_on_reject(pqcw_ctrl_t *c, uint8_t cur, uint8_t min_level) {
  /* I3: only strictly higher levels inside [floor, target] are honoured. */
  if(!PQCW_LEVEL_VALID(min_level) || min_level <= cur || min_level < c->policy.floor ||
     min_level > c->policy.target) {
    c->rejects_ignored++;
    return PQCW_LEVEL_NONE;
  }
  c->rejects_honoured++;
  if(min_level > c->level) {
    c->level = min_level;
    c->lower_streak = 0;
  }
  return min_level;
}
