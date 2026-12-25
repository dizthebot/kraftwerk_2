/* Linked at 0, loaded to 0x80000000: only p_paddr says so. */
PHDRS
{
  code PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
  dynamic PT_DYNAMIC FLAGS(6);
}
SECTIONS
{
  . = 0;
  .text : AT(0x80000000) { *(.text) *(.rodata*) } :code
  .dynsym : { *(.dynsym) } :code
  .dynstr : { *(.dynstr) } :code
  .hash : { *(.hash) *(.gnu.hash) } :code
  .rela.dyn : { *(.rela*) } :code
  .relr.dyn : { *(.relr.dyn) } :code
  . = 0x4000;
  .data : AT(0x80004000) { *(.data) } :data
  .dynamic : { *(.dynamic) } :data :dynamic
  .bss : { *(.bss) } :data
}
