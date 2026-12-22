/* Minimal Cortex-M4 vector table and reset handler for the footprint image. */
#include <stdint.h>
#include <string.h>

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
int main(void);

void Reset_Handler(void) {
  memcpy(&_sdata, &_sidata, (size_t)((uint8_t *)&_edata - (uint8_t *)&_sdata));
  memset(&_sbss, 0, (size_t)((uint8_t *)&_ebss - (uint8_t *)&_sbss));
  main();
  for(;;) {
  }
}

static void Default_Handler(void) {
  for(;;) {
  }
}

__attribute__((section(".isr_vector"), used))
const void *const m4_vectors[16] = {
  &_estack, (const void *)Reset_Handler, (const void *)Default_Handler,
  (const void *)Default_Handler,
};
