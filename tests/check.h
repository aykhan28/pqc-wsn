/* Minimal assertion helpers for the native unit tests. */
#ifndef PQCW_CHECK_H
#define PQCW_CHECK_H

#include <stdio.h>

static int g_checks;
static int g_failures;

#define CHECK(cond, ...)                                                    \
  do {                                                                      \
    g_checks++;                                                             \
    if(!(cond)) {                                                           \
      g_failures++;                                                         \
      printf("  FAIL %s:%d: ", __FILE__, __LINE__);                          \
      printf(__VA_ARGS__);                                                  \
      printf("\n");                                                         \
    }                                                                       \
  } while(0)

#define CHECK_EQ(a, b, what)                                                \
  CHECK((long long)(a) == (long long)(b), "%s: got %lld, expected %lld",     \
        what, (long long)(a), (long long)(b))

#define TEST_SUMMARY(name)                                                  \
  (printf("%s: %s (%d checks, %d failed)\n", name,                          \
          g_failures ? "FAIL" : "PASS", g_checks, g_failures),              \
   g_failures ? 1 : 0)

/* Deterministic xorshift32 for loss patterns and fuzzing. */
static inline unsigned xs32(unsigned *s) {
  unsigned x = *s;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return *s = x;
}

#endif /* PQCW_CHECK_H */
