/* Three program headers: executable text, then two read-only PT_LOADs --
   one holding code (a payload the firmware remaps), one holding data. */
PHDRS { text PT_LOAD FLAGS(5); rocode PT_LOAD FLAGS(4); rodata PT_LOAD FLAGS(4); }
SECTIONS {
  . = 0x200000;  .text   : { *(.text) }   :text
  . = 0x300000;  .rocode : { *(.rocode) } :rocode
  . = 0x400000;  .rodata : { *(.rodata) } :rodata
}
