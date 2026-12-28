# Native unit tests for the pqc-wsn protocol stack.
#
#   make            build all tests
#   make run        build and run all tests (exit status != 0 on failure)
#   make size-m4    Cortex-M4 (-Os) .text/.data/.bss of the protocol stack
#   make clean

PQCW_ROOT := ..
include $(PQCW_ROOT)/src/pqcw.mk

BUILD   := build
CC      ?= cc
WARN    := -Wall -Wextra -Wpedantic -Werror
CFLAGS  := -O2 -std=c99 -g $(PQCW_INCLUDES)

TESTS := test_handshake test_pqfrag test_controller test_ephcell

PQCW_OBJS := $(patsubst $(PQCW_ROOT)/src/%.c,$(BUILD)/pqcw/%.o,$(PQCW_SRCS))
PQCLEAN_LIBS := $(foreach s,$(PQCLEAN_SCHEMES),$(BUILD)/lib$(notdir $(s)).a)
COMMON_OBJS := $(BUILD)/pqclean/fips202.o $(BUILD)/pqclean/sha2.o

.PHONY: all run size-m4 clean
all: $(addprefix $(BUILD)/,$(TESTS))

run: all
	@rc=0; for t in $(TESTS); do ./$(BUILD)/$$t || rc=1; done; exit $$rc

$(BUILD)/test_%: test_%.c check.h $(PQCW_OBJS) $(PQCLEAN_LIBS) $(COMMON_OBJS)
	$(CC) $(CFLAGS) $(WARN) -o $@ $< $(PQCW_OBJS) $(PQCLEAN_LIBS) $(COMMON_OBJS)

# Project sources: strict warnings, -Werror.
$(BUILD)/pqcw/%.o: $(PQCW_ROOT)/src/%.c $(wildcard $(PQCW_ROOT)/src/*/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) -c $< -o $@

# Third-party PQClean code: compiled as-is (no -Werror).
$(BUILD)/pqclean/%.o: $(PQCLEAN_DIR)/common/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/lib%.a:
	@mkdir -p $(BUILD)/$*
	@src=$$(ls -d $(PQCLEAN_DIR)/crypto_*/$*/clean); \
	for f in $$src/*.c; do \
	  $(CC) $(CFLAGS) -I$$src -c $$f -o $(BUILD)/$*/$$(basename $$f .c).o || exit 1; \
	done
	ar rcs $@ $(BUILD)/$*/*.o

# ---------------------------------------------------------------- #
# Cortex-M4 footprint of the protocol stack (objects, -Os).        #
# ---------------------------------------------------------------- #
M4_CC     := arm-none-eabi-gcc
M4_SIZE   := arm-none-eabi-size
M4_CFLAGS := -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -Os -std=c99 \
             -ffunction-sections -fdata-sections $(PQCW_INCLUDES)

size-m4:
	@mkdir -p $(BUILD)/m4
	@for f in $(PQCW_SRCS); do \
	  $(M4_CC) $(M4_CFLAGS) $(WARN) -c $$f -o $(BUILD)/m4/$$(basename $$f .c).o || exit 1; \
	done
	@echo "== pqc-wsn protocol stack (Cortex-M4, -Os) =="
	@$(M4_SIZE) $(BUILD)/m4/*.o

clean:
	rm -rf build
