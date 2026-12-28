/*
 * Fragmentation-aware ephemeral TSCH cells (Phase 4.7b, Stage 1) -- portable
 * core. See ephcell.h and docs/ARCHITECTURE.md, Section 2.6.
 */
#include "ephcell.h"

#include <string.h>

unsigned eph_popcount(eph_mask_t m) {
  unsigned n = 0;
  while(m) {
    m &= m - 1u;
    n++;
  }
  return n;
}

static uint32_t xs(uint32_t *s) {
  uint32_t x = *s;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return *s = x;
}

static uint32_t seed_of(uint32_t v) {
  uint32_t s = v * 2654435761u + 0x9e3779b9u;
  return s ? s : 1u;
}

/* Fisher-Yates over list[0..n) with the given seed. */
static void shuffle(uint8_t *list, unsigned n, uint32_t seed) {
  uint32_t s = seed_of(seed);
  for(unsigned i = n; i > 1; i--) {
    unsigned j = xs(&s) % i;
    uint8_t tmp = list[i - 1];
    list[i - 1] = list[j];
    list[j] = tmp;
  }
}

eph_mask_t eph_rx_set(uint16_t x) {
  uint8_t list[EPH_L];
  unsigned n = 0;
  eph_mask_t m = 0;
  for(unsigned i = 0; i < EPH_L; i++) {
    if(i != eph_h(x)) {
      list[n++] = (uint8_t)i;
    }
  }
  shuffle(list, n, x);
  for(unsigned i = 0; i < EPH_R && i < n; i++) {
    m |= (eph_mask_t)1u << list[i];
  }
  return m;
}

eph_mask_t eph_tx_set(uint16_t s, uint16_t x, eph_mask_t excl) {
  uint8_t list[EPH_L];
  unsigned n = 0, got = 0;
  eph_mask_t rx = eph_rx_set(x), m = 0;
  excl |= (eph_mask_t)1u << eph_h(s);
  for(unsigned i = 0; i < EPH_L; i++) {
    if(rx & ((eph_mask_t)1u << i)) {
      list[n++] = (uint8_t)i;
    }
  }
  shuffle(list, n, ((uint32_t)s << 16) ^ x ^ 0x5bd1e995u);
  for(unsigned i = 0; i < n && got < EPH_N; i++) {
    eph_mask_t b = (eph_mask_t)1u << list[i];
    if(!(excl & b)) {
      m |= b;
      got++;
    }
  }
  return m;
}

eph_mask_t eph_tx_cand(uint16_t s, uint16_t x, eph_mask_t excl) {
  return eph_rx_set(x) & ~(excl | ((eph_mask_t)1u << eph_h(s)));
}

eph_mask_t eph_tx_active(uint16_t s, uint16_t x, eph_mask_t cand, uint32_t sfn) {
  uint8_t list[EPH_L];
  unsigned n = 0;
  eph_mask_t m = 0;
  if(eph_popcount(cand) <= EPH_N) {
    return cand;
  }
  for(unsigned i = 0; i < EPH_L; i++) {
    if(cand & ((eph_mask_t)1u << i)) {
      list[n++] = (uint8_t)i;
    }
  }
  shuffle(list, n, ((uint32_t)s << 16) ^ x ^ (sfn * 0x85ebca6bu) ^ 0xc2b2ae35u);
  for(unsigned i = 0; i < EPH_N; i++) {
    m |= (eph_mask_t)1u << list[i];
  }
  return m;
}

uint32_t eph_pace_slots(uint8_t k, uint16_t etx_x128, uint8_t n, uint16_t c_x1000,
                        uint16_t beta_x100) {
  uint64_t num, den;
  if(n == 0) {
    return 0;
  }
  if(c_x1000 > 900u) {
    c_x1000 = 900u;
  }
  num = (uint64_t)beta_x100 * k * EPH_L * etx_x128 * 1000u;
  den = (uint64_t)100u * n * 128u * (1000u - c_x1000);
  return (uint32_t)((num + den - 1u) / den);
}

/* ------------------------------------------------------------------ */
static int key_eq(eph_key_t a, eph_key_t b) {
  return a.src == b.src && a.sid == b.sid && a.msg == b.msg;
}

static void (*end_hook)(const eph_rec_t *r, uint32_t now);

void eph_init(eph_table_t *t) {
  memset(t, 0, sizeof(*t));
}

void eph_set_end_hook(void (*hook)(const eph_rec_t *r, uint32_t now)) {
  end_hook = hook;
}

static void gap_note(eph_rec_t *r, uint32_t now) {
  if(r->n_dg > 0) {
    uint32_t g = now - r->t_dg;
    r->gap_ms = r->gap_ms == 0 ? (g ? g : 1u) : (3u * r->gap_ms + g) / 4u;
  }
  r->t_dg = now;
  if(r->n_dg < 0xffffu) {
    r->n_dg++;
  }
}

uint32_t eph_idle_ms(const eph_rec_t *r) {
  uint32_t k = r->role == EPH_ROLE_RX ? EPH_PIDLE_RX_K : EPH_PIDLE_TX_K;
  uint32_t lo = r->role == EPH_ROLE_RX ? EPH_PIDLE_RX_MIN_MS : EPH_PIDLE_TX_MIN_MS;
  uint32_t v;
  if(r->gap_ms == 0) {
    return EPH_IDLE_MS;
  }
  v = r->gap_ms > EPH_IDLE_MS ? EPH_IDLE_MS : k * r->gap_ms;
  return v < lo ? lo : v > EPH_IDLE_MS ? EPH_IDLE_MS : v;
}

static void rec_free(eph_table_t *t, eph_rec_t *r) {
  memset(r, 0, sizeof(*r));
  t->st.freed++;
}

/* Leaves ACTIVE with the given cause. */
static void rec_end(eph_table_t *t, uint32_t now, eph_rec_t *r, uint8_t cause) {
  if(r->state != EPH_ST_ACTIVE) {
    return;
  }
  t->st.released[cause]++;
  r->cause = cause;
  if(end_hook != NULL) {
    end_hook(r, now);
  }
  if(cause == EPH_REL_LEAVE) {
    rec_free(t, r);
  } else if(r->role == EPH_ROLE_TX) {
    r->state = EPH_ST_DRAINING;
    r->t_end = now + EPH_DRAIN_MS;
  } else if(cause == EPH_REL_SUCCESS || cause == EPH_REL_LAST) {
    r->state = EPH_ST_LINGER;
    r->t_end = now + EPH_LINGER_MS;
  } else {
    rec_free(t, r);
  }
}

/* A new message of (src, sid) ends the records of its older messages. */
static void newer(eph_table_t *t, uint32_t now, eph_key_t k) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_ACTIVE && r->key.src == k.src && r->key.sid == k.sid &&
       r->key.msg != k.msg) {
      rec_end(t, now, r, EPH_REL_NEWER);
    }
  }
}

static eph_rec_t *alloc(eph_table_t *t) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    if(t->rec[i].state == EPH_ST_FREE) {
      return &t->rec[i];
    }
  }
  t->st.res_full++;
  return NULL;
}

eph_rec_t *eph_tx_seen(eph_table_t *t, uint32_t now, eph_key_t k, uint8_t block_cnt,
                       uint16_t next) {
  eph_rec_t *r;
  if(block_cnt < EPH_B_MIN) {
    return NULL;
  }
  newer(t, now, k);
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    r = &t->rec[i];
    if(r->role != EPH_ROLE_TX || !key_eq(r->key, k)) {
      continue;
    }
    if(r->state == EPH_ST_ACTIVE) {
      if(r->next == next) {
        r->t_last = now;
        return r;
      }
      rec_end(t, now, r, EPH_REL_PATH);
    } else if(r->state == EPH_ST_DRAINING && r->cause == EPH_REL_SUCCESS) {
      return NULL; /* late frame of a finished transfer: Orchestra */
    }
  }
  r = alloc(t);
  if(r == NULL) {
    return NULL;
  }
  r->state = EPH_ST_ACTIVE;
  r->role = EPH_ROLE_TX;
  if(++t->gen_next == 0) {
    t->gen_next = 1;
  }
  r->gen = t->gen_next;
  r->key = k;
  r->next = next;
  r->t_start = r->t_last = now;
  t->st.installs_tx++;
  return r;
}

void eph_set_mask(eph_table_t *t, eph_rec_t *r, eph_mask_t mask) {
  r->mask = mask;
  r->mask_set = 1;
  if(eph_popcount(mask) < EPH_N) {
    t->st.cells_short++;
  }
}

void eph_frame_queued(eph_rec_t *r, uint32_t now, uint16_t dg, int last) {
  if(r->cur_cnt == 0 || dg != r->cur_dg) {
    r->cur_dg = dg;
    r->cur_cnt = 0;
    gap_note(r, now);
  }
  if(last) {
    r->end_pending = 1;
  }
  if(r->cur_cnt < 0xffu) {
    r->cur_cnt++;
  }
  if(r->cur_cnt > r->fpd) {
    r->fpd = r->cur_cnt;
  }
}

eph_rec_t *eph_rx_seen(eph_table_t *t, uint32_t now, eph_key_t k, uint8_t block_cnt,
                       uint8_t block_idx) {
  eph_rec_t *r;
  int last = (unsigned)block_idx + 1u >= block_cnt;
  if(block_cnt < EPH_B_MIN) {
    return NULL;
  }
  newer(t, now, k);
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    r = &t->rec[i];
    if(r->role == EPH_ROLE_RX && r->state != EPH_ST_FREE && key_eq(r->key, k)) {
      if(r->state == EPH_ST_ACTIVE) {
        r->t_last = now;
        gap_note(r, now);
        if(last) {
          rec_end(t, now, r, EPH_REL_LAST);
        }
      }
      return r;
    }
  }
  if(last) {
    return NULL; /* nothing more of this round to receive */
  }
  r = alloc(t);
  if(r == NULL) {
    return NULL;
  }
  r->state = EPH_ST_ACTIVE;
  r->role = EPH_ROLE_RX;
  r->key = k;
  r->next = EPH_NONE;
  r->t_start = r->t_last = now;
  gap_note(r, now);
  t->st.installs_rx++;
  return r;
}

void eph_end(eph_table_t *t, uint32_t now, eph_key_t k, uint8_t cause) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    if(t->rec[i].state == EPH_ST_ACTIVE && key_eq(t->rec[i].key, k)) {
      rec_end(t, now, &t->rec[i], cause);
    }
  }
}

void eph_frame_done(eph_table_t *t, uint32_t now, eph_key_t k, uint16_t next, int ok,
                    int in_eph, uint16_t gen) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    eph_rec_t *r = &t->rec[i];
    if(r->state != EPH_ST_ACTIVE || r->role != EPH_ROLE_TX || r->next != next ||
       !key_eq(r->key, k) || r->gen != gen) {
      continue;
    }
    if(ok) {
      if(r->ok_run < 0xffffu) {
        r->ok_run++;
      }
      if(!r->confirmed && r->fpd > 0 && r->ok_run >= 2u * r->fpd - 1u) {
        r->confirmed = 1;
        r->t_conf = now;
        if(r->dg_conf == 0) {
          r->dg_conf = r->n_dg;
        }
        t->st.confirms++;
      }
    } else {
      r->ok_run = 0;
      if(r->confirmed && in_eph) {
        r->confirmed = 0;
        t->st.unconfirms++;
      }
    }
  }
}

void eph_noack_end(eph_table_t *t, uint32_t now, uint16_t next) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_ACTIVE && r->role == EPH_ROLE_TX && r->next == next) {
      rec_end(t, now, r, EPH_REL_NOACK);
    }
  }
}

void eph_path_change(eph_table_t *t, uint32_t now, uint16_t next) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_ACTIVE && r->role == EPH_ROLE_TX &&
       (next == EPH_NONE || r->next == next)) {
      rec_end(t, now, r, EPH_REL_PATH);
    }
  }
}

void eph_leave(eph_table_t *t, uint32_t now) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_ACTIVE) {
      rec_end(t, now, r, EPH_REL_LEAVE);
    } else if(r->state != EPH_ST_FREE) {
      rec_free(t, r);
    }
  }
}

int eph_bind(const eph_table_t *t, uint32_t now, eph_key_t k, uint16_t next) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    const eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_ACTIVE && r->role == EPH_ROLE_TX && r->next == next &&
       key_eq(r->key, k)) {
      return r->confirmed && r->mask != 0 && (uint32_t)(now - r->t_conf) >= EPH_GUARD_MS;
    }
  }
  return 0;
}

const eph_rec_t *eph_tx_rec(const eph_table_t *t, eph_key_t k) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    const eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_ACTIVE && r->role == EPH_ROLE_TX && key_eq(r->key, k)) {
      return r;
    }
  }
  return NULL;
}

static int active_tx_to(const eph_table_t *t, uint16_t next) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    const eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_ACTIVE && r->role == EPH_ROLE_TX && r->next == next &&
       r->mask_set && r->mask != 0) {
      return 1;
    }
  }
  return 0;
}

void eph_tick(eph_table_t *t, uint32_t now, unsigned (*queued)(uint16_t next),
              void (*flush)(uint16_t next)) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    eph_rec_t *r = &t->rec[i];
    switch(r->state) {
    case EPH_ST_ACTIVE:
      if(r->end_pending) {
        rec_end(t, now, r, EPH_REL_LAST);
      } else if((uint32_t)(now - r->t_last) >= EPH_IDLE_MS) {
        rec_end(t, now, r, EPH_REL_IDLE);
      } else if((uint32_t)(now - r->t_last) >= eph_idle_ms(r)) {
        rec_end(t, now, r, EPH_REL_PIDLE);
      } else if((uint32_t)(now - r->t_start) >= EPH_MAX_MS) {
        rec_end(t, now, r, EPH_REL_MAX);
      }
      break;
    case EPH_ST_LINGER:
      if((int32_t)(now - r->t_end) >= 0) {
        rec_free(t, r);
      }
      break;
    default:
      break;
    }
  }
  /* Draining records: freed once no ephemeral-bound frame to their next hop
     is queued (or an ACTIVE record to it keeps the cells), else flushed when
     the drain time expires. */
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    eph_rec_t *r = &t->rec[i];
    if(r->state != EPH_ST_DRAINING) {
      continue;
    }
    if(active_tx_to(t, r->next) || queued(r->next) == 0) {
      t->st.drain_done++;
      rec_free(t, r);
    } else if((int32_t)(now - r->t_end) >= 0) {
      uint16_t nx = r->next;
      t->st.drain_flush++;
      rec_free(t, r);
      flush(nx);
    }
  }
}

unsigned eph_cells_wanted(const eph_table_t *t, uint16_t self, uint16_t cell_next[EPH_L],
                          eph_mask_t *rx) {
  eph_mask_t tx = 0;
  int any_rx = 0;
  for(unsigned i = 0; i < EPH_L; i++) {
    cell_next[i] = EPH_NONE;
  }
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    const eph_rec_t *r = &t->rec[i];
    if(r->state == EPH_ST_FREE) {
      continue;
    }
    if(r->role == EPH_ROLE_RX) {
      any_rx = 1;
      continue;
    }
    for(unsigned b = 0; b < EPH_L; b++) {
      if((r->mask & ((eph_mask_t)1u << b)) && cell_next[b] == EPH_NONE) {
        cell_next[b] = r->next;
        tx |= (eph_mask_t)1u << b;
      }
    }
  }
  *rx = any_rx ? (eph_rx_set(self) & ~tx) : 0;
  return eph_popcount(tx) + eph_popcount(*rx);
}

unsigned eph_live(const eph_table_t *t) {
  unsigned n = 0;
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    n += t->rec[i].state != EPH_ST_FREE;
  }
  return n;
}

eph_mask_t eph_tx_mask_others(const eph_table_t *t, uint16_t next) {
  eph_mask_t m = 0;
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    const eph_rec_t *r = &t->rec[i];
    if(r->state != EPH_ST_FREE && r->role == EPH_ROLE_TX && r->next != next) {
      m |= r->mask;
    }
  }
  return m;
}

eph_mask_t eph_tx_mask_to(const eph_table_t *t, uint16_t next) {
  for(unsigned i = 0; i < EPH_N_RES; i++) {
    const eph_rec_t *r = &t->rec[i];
    if(r->state != EPH_ST_FREE && r->role == EPH_ROLE_TX && r->next == next &&
       r->mask_set) {
      return r->mask;
    }
  }
  return 0;
}
