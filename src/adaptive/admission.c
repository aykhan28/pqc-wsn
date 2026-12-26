#include "admission.h"

#include <string.h>

void pqcw_adm_cfg_default(pqcw_adm_cfg_t *cfg, int tsch) {
  cfg->etx_max_x128 = 256;        /* ETX 2.0 */
  cfg->qfree_min = 4;
  cfg->stable_s = tsch ? 120 : 60;
  cfg->base_s = tsch ? 30 : 8;
  cfg->max_window_s = tsch ? 480 : 120;
  cfg->max_defer_s = tsch ? 900 : 300;
}

void pqcw_adm_init(pqcw_adm_t *st) {
  memset(st, 0, sizeof(*st));
}

uint8_t pqcw_adm_signals(const pqcw_adm_cfg_t *cfg, const pqcw_adm_in_t *in) {
  uint8_t r = 0;
  if(!in->has_parent) {
    r |= PQCW_ADM_NO_PARENT;
  }
  if(in->etx_x128 > cfg->etx_max_x128) {
    r |= PQCW_ADM_ETX;
  }
  if(in->qfree < cfg->qfree_min) {
    r |= PQCW_ADM_QUEUE;
  }
  if(in->since_switch_s < cfg->stable_s) {
    r |= PQCW_ADM_UNSTABLE;
  }
  return r;
}

uint16_t pqcw_adm_check(pqcw_adm_t *st, const pqcw_adm_cfg_t *cfg, const pqcw_adm_in_t *in,
                        uint32_t rnd) {
  uint32_t w;
  uint16_t d;
  st->last_reasons = pqcw_adm_signals(cfg, in);
  if(st->last_reasons == 0 || st->deferred_s >= cfg->max_defer_s) {
    if(st->last_reasons != 0) {
      st->forced++;
    }
    st->admitted++;
    st->attempts = 0;
    st->deferred_s = 0;
    return 0;
  }
  w = (uint32_t)cfg->base_s << (st->attempts < 15 ? st->attempts : 15);
  if(w > cfg->max_window_s || w == 0) {
    w = cfg->max_window_s ? cfg->max_window_s : 1u;
  }
  d = (uint16_t)(1u + rnd % w);
  if(st->deferred_s + d > cfg->max_defer_s) {
    d = (uint16_t)(cfg->max_defer_s - st->deferred_s); /* > 0: checked above */
  }
  st->attempts++;
  st->deferred_s += d;
  st->deferrals++;
  st->deferred_total_s += d;
  return d;
}
