# PQC smoke test and Cortex-M4 code-size probe, built against third_party/pqclean.
#
#   make run       build and run the host smoke test (ML-KEM-512/768/1024, ML-DSA-44)
#   make size-m4   cross-compile ML-KEM-512/768/1024 for Cortex-M4 (-Os) and
#                  report per-scheme .text/.data/.bss of the object files
#   make clean

PQCLEAN  := ../../third_party/pqclean
COMMON   := $(PQCLEAN)/common
BUILD    := build
SCHEMES  := ml-kem-512 ml-kem-768 ml-kem-1024 ml-dsa-44

CC      ?= cc
CFLAGS  := -O2 -std=c99 -Wall -Wextra -Wpedantic -I$(COMMON)

M4_CC     := arm-none-eabi-gcc
M4_SIZE   := arm-none-eabi-size
M4_CFLAGS := -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -Os -std=c99 \
             -ffunction-sections -fdata-sections -I$(COMMON)
M4_KEMS   := ml-kem-512 ml-kem-768 ml-kem-1024

# One static library per scheme. Each scheme is compiled with its own clean/
# directory on the include path, because all schemes share internal header names.
LIBS := $(foreach s,$(SCHEMES),$(BUILD)/host/lib$(s).a)

.PHONY: all run size-m4 clean
all: $(BUILD)/test_pqc_smoke

$(BUILD)/test_pqc_smoke: test_pqc_smoke.c $(LIBS) $(BUILD)/host/libcommon.a
	$(CC) $(CFLAGS) -o $@ $^

$(BUILD)/host/lib%.a:
	@mkdir -p $(BUILD)/host/$*
	@src=$$(ls -d $(PQCLEAN)/crypto_*/$*/clean); \
	for f in $$src/*.c; do \
	  echo "CC $$f"; \
	  $(CC) $(CFLAGS) -I$$src -c $$f -o $(BUILD)/host/$*/$$(basename $$f .c).o || exit 1; \
	done
	ar rcs $@ $(BUILD)/host/$*/*.o

$(BUILD)/host/libcommon.a: $(COMMON)/fips202.c $(COMMON)/randombytes.c
	@mkdir -p $(BUILD)/host/common
	$(CC) $(CFLAGS) -c $(COMMON)/fips202.c -o $(BUILD)/host/common/fips202.o
	$(CC) $(CFLAGS) -c $(COMMON)/randombytes.c -o $(BUILD)/host/common/randombytes.o
	ar rcs $@ $(BUILD)/host/common/*.o

run: $(BUILD)/test_pqc_smoke
	./$(BUILD)/test_pqc_smoke

size-m4:
	@for k in $(M4_KEMS); do \
	  mkdir -p $(BUILD)/m4/$$k; \
	  for f in $(PQCLEAN)/crypto_kem/$$k/clean/*.c; do \
	    $(M4_CC) $(M4_CFLAGS) -I$(PQCLEAN)/crypto_kem/$$k/clean -c $$f \
	      -o $(BUILD)/m4/$$k/$$(basename $$f .c).o || exit 1; \
	  done; \
	  echo "== $$k (Cortex-M4, -Os, objects only, excl. FIPS 202) =="; \
	  $(M4_SIZE) -t $(BUILD)/m4/$$k/*.o | tail -1; \
	done
	@mkdir -p $(BUILD)/m4/common
	@$(M4_CC) $(M4_CFLAGS) -c $(COMMON)/fips202.c -o $(BUILD)/m4/common/fips202.o
	@echo "== FIPS 202 / SHAKE (shared) =="
	@$(M4_SIZE) -t $(BUILD)/m4/common/fips202.o | tail -1

clean:
	rm -rf build
