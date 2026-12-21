#include "ratelimit.h"

#include <string.h>

void pqcw_rl_init(pqcw_rl_t *rl, uint32_t window_s, uint8_t per_peer, uint8_t total) {
  memset(rl, 0, sizeof(*rl));
  rl->window_s = window_s ? window_s : 1;
  rl->per_peer = per_peer;
  rl->total = total;
}

int pqcw_rl_allow(pqcw_rl_t *rl, uint16_t peer, uint32_t now_s) {
  uint32_t w = now_s / rl->window_s;
  pqcw_rl_slot_t *s = NULL, *victim = &rl->slot[0];

  if(w != rl->cur_window) {
    rl->cur_window = w;
    rl->cur_total = 0;
  }
  for(unsigned i = 0; i < PQCW_RL_SLOTS; i++) {
    pqcw_rl_slot_t *x = &rl->slot[i];
    if(x->used && x->peer == peer) {
      s = x;
      break;
    }
    if(!x->used || x->window < victim->window) {
      victim = x;
    }
  }
  if(s == NULL) {
    s = victim;
    s->used = 1;
    s->peer = peer;
    s->window = w;
    s->count = 0;
  }
  if(s->window != w) {
    s->window = w;
    s->count = 0;
  }
  if(s->count >= rl->per_peer || rl->cur_total >= rl->total) {
    rl->dropped++;
    return 0;
  }
  s->count++;
  rl->cur_total++;
  return 1;
}
