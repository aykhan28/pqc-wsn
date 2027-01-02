# Contiki-NG node application for the four experimental systems
# (docs/ARCHITECTURE.md, Section 4.1):
#
#   PQCW_CFG = baseline_sig     ML-KEM + ML-DSA-44, standard 6LoWPAN (RAW), QUEUEBUF 24
#              kem_auth_raw     KEM-Auth,           standard 6LoWPAN (RAW), QUEUEBUF 24
#              kem_auth_pqfrag  KEM-Auth + PQ-Frag (fixed k),               QUEUEBUF 8
#              full_adaptive    KEM-Auth + PQ-Frag + adaptive controller,   QUEUEBUF 8
#              classical        X25519 + Ed25519,   standard 6LoWPAN (RAW), QUEUEBUF 8
#              hybrid           X25519 + ML-KEM-512 KEM-Auth + PQ-Frag,     QUEUEBUF 8
#   PQCW_MAC = csma | tsch (TSCH with Orchestra, RPL-Lite non-storing rule)
#
#   make TARGET=cooja pqc-node.cooja PQCW_CFG=kem_auth_pqfrag PQCW_MAC=csma

CONTIKI_PROJECT = pqc-node
all: $(CONTIKI_PROJECT)

PQCW_ROOT := $(abspath ../..)
CONTIKI = $(PQCW_ROOT)/third_party/contiki-ng
include $(PQCW_ROOT)/src/pqcw.mk

PQCW_CFG ?= kem_auth_pqfrag
PQCW_MAC ?= csma
PQCW_LEVEL ?= 0
PQCW_K ?= 2

ifeq ($(PQCW_CFG),baseline_sig)
  CFLAGS += -DPQCW_CFG_PROTO=1 -DPQCW_CFG_SELECTIVE=0 -DPQCW_CFG_ADAPTIVE=0
else ifeq ($(PQCW_CFG),kem_auth_raw)
  CFLAGS += -DPQCW_CFG_PROTO=0 -DPQCW_CFG_SELECTIVE=0 -DPQCW_CFG_ADAPTIVE=0
else ifeq ($(PQCW_CFG),kem_auth_pqfrag)
  CFLAGS += -DPQCW_CFG_PROTO=0 -DPQCW_CFG_SELECTIVE=1 -DPQCW_CFG_ADAPTIVE=0
else ifeq ($(PQCW_CFG),full_adaptive)
  CFLAGS += -DPQCW_CFG_PROTO=0 -DPQCW_CFG_SELECTIVE=1 -DPQCW_CFG_ADAPTIVE=1
else ifeq ($(PQCW_CFG),classical)
  CFLAGS += -DPQCW_CFG_PROTO=2 -DPQCW_CFG_SELECTIVE=0 -DPQCW_CFG_ADAPTIVE=0
else ifeq ($(PQCW_CFG),hybrid)
  CFLAGS += -DPQCW_CFG_PROTO=3 -DPQCW_CFG_SELECTIVE=1 -DPQCW_CFG_ADAPTIVE=0
else
  $(error Unknown PQCW_CFG '$(PQCW_CFG)')
endif
CFLAGS += -DPQCW_CFG_NAME=\"$(PQCW_CFG)\" -DPQCW_MAC_NAME=\"$(PQCW_MAC)\"
CFLAGS += -DPQCW_CFG_LEVEL=$(PQCW_LEVEL) -DPQCW_CFG_K=$(PQCW_K)

# PQCW_QBUF=stock: stock Contiki-NG queue/fragment buffers (8/12) for every
# system (Experiment B); default: fair configuration (see project-conf.h).
PQCW_QBUF ?= fair
ifeq ($(PQCW_QBUF),stock)
  CFLAGS += -DPQCW_QBUF_STOCK=1
else ifneq ($(filter-out fair,$(PQCW_QBUF)),)
  # Numeric value: explicit QUEUEBUF_CONF_NUM (Experiment D sensitivity).
  CFLAGS += -DPQCW_QBUF_NUM=$(PQCW_QBUF)
endif

# PQCW_DIAG=1: uIP statistics and verbose RPL/6LoWPAN logs (Experiment D).
PQCW_DIAG ?= 0
CFLAGS += -DPQCW_DIAG=$(PQCW_DIAG)

# PQCW_MESH=1: multi-session responder for the 20-node mesh (Experiment F).
# PQCW_FIX47=1: Phase 4.7a fixes (Orchestra RPL non-storing unicast rule with
# contiki-ng/contiki-ng PR #3355, fixing issue #3354; PQ-Frag failures signalled
# on the feedback path are handled like RTO failures). 0 reproduces Phases 4-4.6.
PQCW_FIX47 ?= 0
CFLAGS += -DPQCW_FIX47=$(PQCW_FIX47)
# The PQ-Frag feedback-path failure fix follows PQCW_FIX47 unless set explicitly
# (PQCW_FIX_FAILED=0 isolates the Orchestra fix, Phase 4.7a ablation).
PQCW_FIX_FAILED ?= $(PQCW_FIX47)
CFLAGS += -DPQCW_FIX_FAILED=$(PQCW_FIX_FAILED)
PQCW_MESH ?= 0
ifeq ($(PQCW_MESH),1)
  CFLAGS += -DPQCW_RESP_SLOTS=8
endif

# PQCW_RAW_DGRAM: UDP payload of a RAW datagram (default 1200 B, pqfrag.h).
ifneq ($(PQCW_RAW_DGRAM),)
  CFLAGS += -DPQF_CONF_RAW_MAX_DGRAM=$(PQCW_RAW_DGRAM)u
endif

ifeq ($(PQCW_MAC),tsch)
  MAKE_MAC = MAKE_MAC_TSCH
  MODULES += os/services/orchestra
  CFLAGS += -DPQCW_TSCH=1
  ifeq ($(PQCW_FIX47),1)
    PROJECT_SOURCEFILES += orchestra-rule-unicast-rpl-ns-pr3355.c
  endif
  # Phase 4.7a Experiment I: TSCH burst mode (TSCH_CONF_BURST_MAX_LEN) and a
  # link-time probe that counts burst slots coinciding with Orchestra cells.
  PQCW_BURST ?= 0
  ifneq ($(PQCW_BURST),0)
    CFLAGS += -DTSCH_CONF_BURST_MAX_LEN=$(PQCW_BURST) -DPQCW_BURST_PROBE=1
    PROJECT_SOURCEFILES += pqcw-burst-probe.c
    LDFLAGS += -Wl,--wrap,tsch_packet_set_frame_pending -Wl,--wrap,tsch_packet_get_frame_pending
  endif
  # Phase 4.7a I2 diagnosis: TSCH queue / transmission probe (pqcw-queue-probe.c).
  PQCW_QPROBE ?= 0
  CFLAGS += -DPQCW_QPROBE=$(PQCW_QPROBE)
  ifneq ($(PQCW_QPROBE),0)
    PROJECT_SOURCEFILES += pqcw-queue-probe.c
    LDFLAGS += -Wl,--wrap,tsch_queue_add_packet -Wl,--wrap,tsch_queue_free_packet
    LDFLAGS += -Wl,--wrap,tsch_queue_packet_sent -Wl,--wrap,tsch_queue_update_time_source
  endif
  # Phase 4.7b Stage 1: ephemeral TSCH cells (pqcw-eph.c, design in
  # docs/ARCHITECTURE.md Section 2.6). Needs the PR #3355 rule, the queue
  # probe (frame outcomes) and no burst mode. PQCW_UALOG=1 logs every unicast
  # transmission attempt (neighbour interference metric, any build).
  PQCW_EPH ?= 0
  PQCW_UALOG ?= 0
  PQCW_LSTLOG ?= 0
  CFLAGS += -DPQCW_EPH=$(PQCW_EPH) -DPQCW_UALOG=$(PQCW_UALOG) -DPQCW_LSTLOG=$(PQCW_LSTLOG)
  ifneq ($(PQCW_EPH),0)
    ifneq ($(PQCW_FIX47),1)
      $(error PQCW_EPH=1 needs PQCW_FIX47=1)
    endif
    ifeq ($(PQCW_QPROBE),0)
      $(error PQCW_EPH=1 needs PQCW_QPROBE=1)
    endif
    ifneq ($(PQCW_BURST),0)
      $(error PQCW_EPH=1 needs PQCW_BURST=0)
    endif
    PROJECT_SOURCEFILES += pqcw-eph.c
    LDFLAGS += -Wl,--wrap,tcpip_input -Wl,--wrap,tsch_schedule_get_next_active_link
    LDFLAGS += -Wl,--wrap,tsch_queue_get_unicast_packet_for_any
    ifneq ($(PQCW_EPH_EB_GUARD),)
      CFLAGS += -DPQCW_EPH_EB_GUARD=$(PQCW_EPH_EB_GUARD)
    endif
  endif
else ifeq ($(PQCW_MAC),csma)
  MAKE_MAC = MAKE_MAC_CSMA
  CFLAGS += -DPQCW_TSCH=0
else
  $(error Unknown PQCW_MAC '$(PQCW_MAC)')
endif

# Protocol stack sources (compiled with Contiki-NG's warning flags).
PROJECTDIRS += $(PQCW_ROOT)/src/crypto $(PQCW_ROOT)/src/transport $(PQCW_ROOT)/src/adaptive
PROJECT_SOURCEFILES += $(notdir $(PQCW_SRCS)) pqcw-telemetry.c pqcw-attack.c
CFLAGS += $(PQCW_INCLUDES) -I$(PQCW_ROOT)/src

# PQClean "clean" code needs a large stack (ML-DSA-44 sign: ~52 KB).
CFLAGS += -DCOOJA_MTARCH_STACKSIZE=131072

# Unicast MAC transmission counting (incl. retries).
LDFLAGS += -Wl,--wrap,link_stats_packet_sent

# PQClean as one position-independent archive, built once outside build/
# (Cooja cleans build/ before each simulation).
PQCLEAN_BUILD := $(PQCW_ROOT)/src/node/pqclean-build
PQCLEAN_LIB := $(PQCLEAN_BUILD)/libpqclean.a
MONOCYPHER_LIB := $(PQCLEAN_BUILD)/libmonocypher.a
PROJECT_LIBRARIES += $(PQCLEAN_LIB) $(MONOCYPHER_LIB)

$(MONOCYPHER_LIB): $(MONOCYPHER_SRCS)
	@mkdir -p $(PQCLEAN_BUILD)
	gcc -O2 -fPIC -std=c99 -I$(MONOCYPHER_DIR)/src -I$(MONOCYPHER_DIR)/src/optional \
	  -c $(MONOCYPHER_DIR)/src/monocypher.c -o $(PQCLEAN_BUILD)/monocypher.o
	gcc -O2 -fPIC -std=c99 -I$(MONOCYPHER_DIR)/src -I$(MONOCYPHER_DIR)/src/optional \
	  -c $(MONOCYPHER_DIR)/src/optional/monocypher-ed25519.c -o $(PQCLEAN_BUILD)/monocypher_ed25519.o
	ar rcs $@ $(PQCLEAN_BUILD)/monocypher.o $(PQCLEAN_BUILD)/monocypher_ed25519.o

$(PQCLEAN_LIB):
	@mkdir -p $(PQCLEAN_BUILD)
	@for s in $(PQCLEAN_SCHEMES); do \
	  d=$(PQCLEAN_DIR)/$$s/clean; n=$$(basename $$s | tr '-' '_'); \
	  for f in $$d/*.c; do \
	    gcc -O2 -fPIC -std=c99 -I$(PQCLEAN_DIR)/common -I$$d -c $$f \
	      -o $(PQCLEAN_BUILD)/$${n}_$$(basename $$f .c).o || exit 1; \
	  done; \
	done
	@for f in $(PQCLEAN_COMMON_SRCS); do \
	  gcc -O2 -fPIC -std=c99 -I$(PQCLEAN_DIR)/common -c $$f \
	    -o $(PQCLEAN_BUILD)/common_$$(basename $$f .c).o || exit 1; \
	done
	ar rcs $@ $(PQCLEAN_BUILD)/*.o

include $(CONTIKI)/Makefile.include
