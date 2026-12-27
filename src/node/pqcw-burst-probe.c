/*
 * TSCH burst-mode probe (Phase 4.7a, Experiment I preparation).
 *
 * With TSCH_CONF_BURST_MAX_LEN > 0, a transmitter that has more frames for the
 * same neighbour sets the 802.15.4 frame-pending bit, and after an ACK both
 * sides replay the current link in the next timeslot on the same channel,
 * regardless of the cells the scheduler (Orchestra) has placed there
 * (tsch-slot-operation.c). This probe counts how often such a burst slot
 * coincides with a scheduled Orchestra cell, without modifying third_party/:
 * the two frame-pending accessors of tsch-packet.c are wrapped at link time
 * (-Wl,--wrap), and at each call the cells of every slotframe at ASN + 1 are
 * inspected.
 *
 * - Transmitter side, tsch_packet_set_frame_pending(): a burst slot is
 *   requested (it is used only if the frame is acknowledged).
 * - Receiver side, tsch_packet_get_frame_pending() returning 1: the receiver
 *   schedules the burst slot (bursts actually carried out).
 *
 * For each side the probe counts the burst slots and those that coincide with
 * at least one cell, per slotframe handle 0 (EB), 1 (unicast) and 2 (common).
 */
#include "contiki.h"
#include "net/mac/tsch/tsch.h"
#include "net/mac/tsch/tsch-packet.h"
#include "net/mac/tsch/tsch-schedule.h"

#define PROBE_SF 3

struct pqcw_burst_probe {
  uint32_t slots;            /* burst slots */
  uint32_t overlap;          /* burst slots with >= 1 scheduled cell */
  uint32_t overlap_sf[PROBE_SF]; /* per slotframe handle */
};

struct pqcw_burst_probe pqcw_burst_tx, pqcw_burst_rx;

void __real_tsch_packet_set_frame_pending(uint8_t *buf, int buf_size);
int __real_tsch_packet_get_frame_pending(uint8_t *buf, int buf_size);

static void
probe_next_slot(struct pqcw_burst_probe *p)
{
  struct tsch_asn_t next = tsch_current_asn;
  int any = 0;
  TSCH_ASN_INC(next, 1);
  p->slots++;
  for(uint16_t h = 0; h < PROBE_SF; h++) {
    struct tsch_slotframe *sf = tsch_schedule_get_slotframe_by_handle(h);
    if(sf == NULL) {
      continue;
    }
    uint16_t ts = TSCH_ASN_MOD(next, sf->size);
    for(struct tsch_link *l = list_head(sf->links_list); l != NULL; l = list_item_next(l)) {
      if(l->timeslot == ts) {
        p->overlap_sf[h]++;
        any = 1;
        break;
      }
    }
  }
  if(any) {
    p->overlap++;
  }
}

void
__wrap_tsch_packet_set_frame_pending(uint8_t *buf, int buf_size)
{
  probe_next_slot(&pqcw_burst_tx);
  __real_tsch_packet_set_frame_pending(buf, buf_size);
}

int
__wrap_tsch_packet_get_frame_pending(uint8_t *buf, int buf_size)
{
  int r = __real_tsch_packet_get_frame_pending(buf, buf_size);
  if(r) {
    probe_next_slot(&pqcw_burst_rx);
  }
  return r;
}
