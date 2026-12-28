# Shared source list for the pqc-wsn protocol stack (native tests and
# Contiki-NG node builds). Include with PQCW_ROOT set to the repository root.

PQCLEAN_DIR ?= $(PQCW_ROOT)/third_party/pqclean

PQCW_SRCS := \
  $(PQCW_ROOT)/src/crypto/drbg.c \
  $(PQCW_ROOT)/src/crypto/hkdf.c \
  $(PQCW_ROOT)/src/crypto/pqc_cost.c \
  $(PQCW_ROOT)/src/crypto/pqc_prim.c \
  $(PQCW_ROOT)/src/crypto/handshake.c \
  $(PQCW_ROOT)/src/crypto/kem_auth.c \
  $(PQCW_ROOT)/src/crypto/baseline_sig.c \
  $(PQCW_ROOT)/src/transport/pqfrag.c \
  $(PQCW_ROOT)/src/transport/ephcell.c \
  $(PQCW_ROOT)/src/adaptive/policy.c \
  $(PQCW_ROOT)/src/adaptive/controller.c \
  $(PQCW_ROOT)/src/adaptive/ratelimit.c \
  $(PQCW_ROOT)/src/adaptive/admission.c

# PQClean schemes and shared code (randombytes is provided by src/crypto/drbg.c).
PQCLEAN_SCHEMES := crypto_kem/ml-kem-512 crypto_kem/ml-kem-768 \
                   crypto_kem/ml-kem-1024 crypto_sign/ml-dsa-44
PQCLEAN_COMMON_SRCS := $(PQCLEAN_DIR)/common/fips202.c $(PQCLEAN_DIR)/common/sha2.c

PQCW_INCLUDES := -I$(PQCLEAN_DIR)/common -I$(PQCLEAN_DIR)
