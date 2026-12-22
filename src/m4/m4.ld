/* Generic Cortex-M4 layout (1 MB flash / 256 KB RAM, nRF52840-class). The
   footprint script checks the result against smaller parts separately. */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 1024K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 256K
}
ENTRY(Reset_Handler)
SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text*) *(.glue_7) *(.glue_7t) *(.eh_frame) KEEP(*(.init)) KEEP(*(.fini)) } > FLASH
  .rodata : { *(.rodata*) } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { _sdata = .; *(.data*) _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) _ebss = .; } > RAM
  /* newlib-nano heap (PQClean FIPS 202 contexts are malloc'ed) starts here. */
  PROVIDE(end = _ebss);
  PROVIDE(__end__ = _ebss);
  _estack = ORIGIN(RAM) + LENGTH(RAM);
}
