/*
 * Congestion-aware re-keying admission control (Phase 4.6, Pillar 3
 * extension; docs/ARCHITECTURE.md, Section 3.6).
 *
 * Before a node starts (or restarts) a handshake it checks local signals of
 * network stress that Phase 4.5 identified as the precursors of the
 * re-keying storm collapse (docs/RESULTS.md, Section 10.3):
 *
 *   - no RPL preferred parent, or TSCH not associated;
 *   - link ETX to the preferred parent above etx_max (MRHOF discards parents
 *     above ETX 4; the default threshold, 2.0, acts well before that);
 *   - fewer than qfree_min free queue buffers (relaying load);
 *   - a parent switch less than stable_s seconds ago.
 *
 * If any signal is present the start is deferred by a uniformly random delay
 * in [1, w] seconds, where the window w = base_s * 2^attempts grows
 * exponentially (capped at max_window_s) with every consecutive deferral of
 * the same start. Once the deferrals of one start reach max_defer_s, the
 * start is admitted anyway (bounded delay; the handshake deadline still
 * applies). A calm check admits immediately and resets the window.
 *
 * Pure and platform-independent: the caller supplies the measurements and a
 * random number.
 */
#ifndef PQCW_ADMISSION_H
#define PQCW_ADMISSION_H

#include <stdint.h>

#define PQCW_ADM_NO_PARENT 0x01u
#define PQCW_ADM_ETX 0x02u
#define PQCW_ADM_QUEUE 0x04u
#define PQCW_ADM_UNSTABLE 0x08u

typedef struct {
  uint16_t etx_max_x128;  /* ETX threshold, x128 (Contiki-NG link-stats) */
  uint8_t qfree_min;      /* minimum free queue buffers */
  uint16_t stable_s;      /* minimum time since the last parent switch */
  uint16_t base_s;        /* first back-off window */
  uint16_t max_window_s;  /* back-off window cap */
  uint16_t max_defer_s;   /* total deferral of one start before forced admission */
} pqcw_adm_cfg_t;

typedef struct {
  uint8_t has_parent;     /* RPL preferred parent present (and TSCH associated) */
  uint16_t etx_x128;      /* ETX to the preferred parent */
  uint8_t qfree;          /* free queue buffers */
  uint32_t since_switch_s; /* seconds since the last parent switch */
} pqcw_adm_in_t;

typedef struct {
  uint8_t attempts;       /* consecutive deferrals of the current start */
  uint32_t deferred_s;    /* deferral accumulated by the current start */
  /* statistics */
  uint32_t admitted;
  uint32_t forced;        /* admitted after max_defer_s */
  uint32_t deferrals;
  uint32_t deferred_total_s;
  uint8_t last_reasons;   /* PQCW_ADM_* bits of the last check */
} pqcw_adm_t;

void pqcw_adm_cfg_default(pqcw_adm_cfg_t *cfg, int tsch);
void pqcw_adm_init(pqcw_adm_t *st);

/* PQCW_ADM_* bits of the signals present (0: calm). */
uint8_t pqcw_adm_signals(const pqcw_adm_cfg_t *cfg, const pqcw_adm_in_t *in);

/* Returns 0 to admit the start now, else the deferral in seconds.
   `rnd` is a uniformly distributed random number. */
uint16_t pqcw_adm_check(pqcw_adm_t *st, const pqcw_adm_cfg_t *cfg, const pqcw_adm_in_t *in,
                        uint32_t rnd);

#endif /* PQCW_ADMISSION_H */
