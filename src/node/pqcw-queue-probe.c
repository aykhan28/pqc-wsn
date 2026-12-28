/*
 * TSCH queue and transmission probe (Phase 4.7a, I2 burst-mode diagnosis).
 *
 * Built only with PQCW_QPROBE=1. Like pqcw-burst-probe.c it does not modify
 * third_party/: four TSCH queue functions are wrapped at link time
 * (-Wl,--wrap), so only calls from other compilation units (tsch.c,
 * tsch-rpl.c, tsch-slot-operation.c) are seen.
 *
 * - tsch_queue_add_packet(): enqueue attempts and failures (MAC_TX_QUEUE_FULL,
 *   including rejections by the scheduler) per frame class (EB, keepalive,
 *   other unicast, other broadcast); peak global TSCH queue length and minimum
 *   number of free queue buffers; enqueue time of every queued frame.
 * - tsch_queue_free_packet() (called by tsch.c after the last transmission):
 *   enqueue-to-done delay per frame class (sum, max, count, successes).
 * - tsch_queue_packet_sent() (called after every transmission attempt):
 *   attempts per class; for unicast data frames the attempts without ACK
 *   (MAC_TX_NOACK), each logged with the destination and the ASN of the
 *   attempt (PQCW_NAK).
 * - tsch_queue_update_time_source(): time-source changes and losses.
 *
 * Phase 4.7b: with PQCW_EPH the wrappers also report every enqueued, sent
 * and freed frame to pqcw-eph.c; with PQCW_UALOG every unicast transmission
 * attempt is logged (PQCW_UA: destination, ASN, channel offset, physical
 * channel, slotframe, burst-continuation flag, MAC status, frame class; a
 * burst continuation stays on the previous slot's channel, IEEE 802.15.4-2015) for the neighbour
 * interference metric (docs/ARCHITECTURE.md, Section 2.6.4).
 *
 * A 1 s ctimer samples the global TSCH queue length and the free queue
 * buffers for the time averages. Counters are printed by pqc-node.c
 * (PQCW_QP lines) at every phase tag; all counters are cumulative except
 * gq_peak and qfree_min, which cover the interval since the previous tag.
 */
#include "contiki.h"
#include "sys/ctimer.h"
#include "sys/node-id.h"
#include "net/packetbuf.h"
#include "net/queuebuf.h"
#include "net/mac/mac.h"
#include "net/mac/tsch/tsch.h"
#include "net/mac/tsch/tsch-queue.h"
#include "net/mac/tsch/tsch-schedule.h"
#include "net/mac/tsch/tsch-slot-operation.h"
#include <stdio.h>

#ifndef PQCW_EPH
#define PQCW_EPH 0
#endif
#ifndef PQCW_UALOG
#define PQCW_UALOG 0
#endif
#if PQCW_EPH
void pqcw_eph_on_add(const struct tsch_packet *p);
void pqcw_eph_on_sent(const struct tsch_packet *p, const struct tsch_link *link, uint8_t status);
void pqcw_eph_on_free(const struct tsch_packet *p);
#endif

#define QP_CLASSES 4 /* 0 EB, 1 keepalive, 2 unicast data, 3 broadcast data */
#define QP_TRACK 48  /* > TSCH packet pool (QUEUEBUF_NUM) of the mesh builds */

struct pqcw_qprobe {
  uint32_t add[QP_CLASSES], add_fail[QP_CLASSES];
  uint32_t done[QP_CLASSES], done_ok[QP_CLASSES];
  uint32_t delay_sum_ms[QP_CLASSES], delay_max_ms[QP_CLASSES];
  uint32_t att[QP_CLASSES], uc_noack;
  uint32_t ts_change, ts_loss;
  uint32_t samples, gq_sum, qfree_sum;
  uint16_t gq_peak, qfree_min;
};

struct pqcw_qprobe pqcw_qprobe = { .qfree_min = 0xffff };

static struct {
  const struct tsch_packet *p;
  clock_time_t t;
  uint8_t cls;
} track[QP_TRACK];

static struct ctimer sample_ct;
static uint8_t sample_on;

struct tsch_packet *__real_tsch_queue_add_packet(const linkaddr_t *addr, uint8_t max_transmissions,
                                                 mac_callback_t sent, void *ptr);
void __real_tsch_queue_free_packet(struct tsch_packet *p);
int __real_tsch_queue_packet_sent(struct tsch_neighbor *n, struct tsch_packet *p,
                                  struct tsch_link *link, uint8_t mac_tx_status);
int __real_tsch_queue_update_time_source(const linkaddr_t *new_addr);

static void
sample(void *ptr)
{
  int gq = tsch_queue_global_packet_count();
  pqcw_qprobe.samples++;
  pqcw_qprobe.gq_sum += gq > 0 ? (uint32_t)gq : 0;
  pqcw_qprobe.qfree_sum += (uint32_t)queuebuf_numfree();
  ctimer_reset(&sample_ct);
}

static uint8_t
frame_class(const linkaddr_t *addr)
{
  if(linkaddr_cmp(addr, &tsch_eb_address)) {
    return 0;
  }
  if(linkaddr_cmp(addr, &tsch_broadcast_address)) {
    return 3;
  }
  /* A TSCH keepalive is an empty unicast data frame. */
  return packetbuf_datalen() == 0 ? 1 : 2;
}

static void
peaks(void)
{
  int gq = tsch_queue_global_packet_count();
  int qf = queuebuf_numfree();
  if(gq > (int)pqcw_qprobe.gq_peak) {
    pqcw_qprobe.gq_peak = (uint16_t)gq;
  }
  if(qf < (int)pqcw_qprobe.qfree_min) {
    pqcw_qprobe.qfree_min = (uint16_t)qf;
  }
}

struct tsch_packet *
__wrap_tsch_queue_add_packet(const linkaddr_t *addr, uint8_t max_transmissions,
                             mac_callback_t sent, void *ptr)
{
  uint8_t cls = frame_class(addr);
  struct tsch_packet *p = __real_tsch_queue_add_packet(addr, max_transmissions, sent, ptr);
  if(!sample_on) {
    sample_on = 1;
    ctimer_set(&sample_ct, CLOCK_SECOND, sample, NULL);
  }
  pqcw_qprobe.add[cls]++;
  if(p == NULL) {
    pqcw_qprobe.add_fail[cls]++;
  } else {
    int free_i = -1;
    for(int i = 0; i < QP_TRACK; i++) {
      if(track[i].p == p || (free_i < 0 && track[i].p == NULL)) {
        free_i = i;
        if(track[i].p == p) {
          break;
        }
      }
    }
    if(free_i >= 0) {
      track[free_i].p = p;
      track[free_i].t = clock_time();
      track[free_i].cls = cls;
    }
  }
  peaks();
#if PQCW_EPH
  pqcw_eph_on_add(p);
#endif
  return p;
}

void
__wrap_tsch_queue_free_packet(struct tsch_packet *p)
{
  for(int i = 0; p != NULL && i < QP_TRACK; i++) {
    if(track[i].p == p) {
      uint8_t c = track[i].cls;
      uint32_t d = (uint32_t)((clock_time() - track[i].t) * 1000u / CLOCK_SECOND);
      pqcw_qprobe.done[c]++;
      pqcw_qprobe.done_ok[c] += p->ret == MAC_TX_OK;
      pqcw_qprobe.delay_sum_ms[c] += d;
      if(d > pqcw_qprobe.delay_max_ms[c]) {
        pqcw_qprobe.delay_max_ms[c] = d;
      }
      track[i].p = NULL;
      break;
    }
  }
#if PQCW_EPH
  pqcw_eph_on_free(p);
#endif
  __real_tsch_queue_free_packet(p);
}

int
__wrap_tsch_queue_packet_sent(struct tsch_neighbor *n, struct tsch_packet *p,
                              struct tsch_link *link, uint8_t mac_tx_status)
{
  uint8_t c = 3;
  for(int i = 0; i < QP_TRACK; i++) {
    if(track[i].p == p) {
      c = track[i].cls;
      break;
    }
  }
  pqcw_qprobe.att[c]++;
  if(n != NULL && !n->is_broadcast && mac_tx_status == MAC_TX_NOACK) {
    pqcw_qprobe.uc_noack++;
    const linkaddr_t *a = tsch_queue_get_nbr_address(n);
    printf("PQCW_NAK id=%u dst=%u cls=%u asn=%lu\n", node_id,
           a != NULL ? a->u8[LINKADDR_SIZE - 1] : 0, c, (unsigned long)tsch_current_asn.ls4b);
  }
#if PQCW_UALOG
  if(n != NULL && !n->is_broadcast && link != NULL) {
    const linkaddr_t *a = tsch_queue_get_nbr_address(n);
    struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(link->slotframe_handle);
    int burst = sf != NULL && TSCH_ASN_MOD(tsch_current_asn, sf->size) != link->timeslot;
    printf("PQCW_UA id=%u dst=%u asn=%lu co=%u ch=%u sf=%u b=%d st=%u cls=%u\n", node_id,
           a != NULL ? a->u8[LINKADDR_SIZE - 1] : 0, (unsigned long)tsch_current_asn.ls4b,
           tsch_current_channel_offset, tsch_current_channel, link->slotframe_handle, burst,
           mac_tx_status, c);
  }
#endif
#if PQCW_EPH
  pqcw_eph_on_sent(p, link, mac_tx_status);
#endif
  return __real_tsch_queue_packet_sent(n, p, link, mac_tx_status);
}

int
__wrap_tsch_queue_update_time_source(const linkaddr_t *new_addr)
{
  int r = __real_tsch_queue_update_time_source(new_addr);
  if(r) {
    if(new_addr == NULL) {
      pqcw_qprobe.ts_loss++;
    } else {
      pqcw_qprobe.ts_change++;
    }
  }
  return r;
}

void
pqcw_qprobe_print(const char *tag)
{
  const struct pqcw_qprobe *q = &pqcw_qprobe;
  printf("PQCW_QP id=%u tag=%s samples=%lu gq_sum=%lu qfree_sum=%lu gq_peak=%u qfree_min=%u"
         " ts_change=%lu ts_loss=%lu uc_noack=%lu\n", node_id, tag,
         (unsigned long)q->samples, (unsigned long)q->gq_sum, (unsigned long)q->qfree_sum,
         q->gq_peak, q->qfree_min, (unsigned long)q->ts_change, (unsigned long)q->ts_loss,
         (unsigned long)q->uc_noack);
  for(int c = 0; c < QP_CLASSES; c++) {
    printf("PQCW_QPC id=%u tag=%s cls=%d add=%lu add_fail=%lu done=%lu done_ok=%lu"
           " delay_sum_ms=%lu delay_max_ms=%lu att=%lu\n", node_id, tag, c,
           (unsigned long)q->add[c], (unsigned long)q->add_fail[c], (unsigned long)q->done[c],
           (unsigned long)q->done_ok[c], (unsigned long)q->delay_sum_ms[c],
           (unsigned long)q->delay_max_ms[c], (unsigned long)q->att[c]);
  }
  pqcw_qprobe.gq_peak = 0;
  pqcw_qprobe.qfree_min = 0xffff;
}
