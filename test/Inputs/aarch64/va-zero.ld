/* A trustlet-like layout: the code segment is linked at virtual address 0,
   with a read-write data segment well above it. A legal link address for a
   PIE/DYN object; Kraftwerk must map the VA-0 code, not drop it. */
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x0;       .text : { *(.text) }   :text
  . = 0x65000;   .data : { *(.data) }   :data
}
