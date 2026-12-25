// Firmware with a container: a header, then an ELF file (inner.elf).
        .text
        .globl  _start
_start:
        bti     c
        ret
        .section .rocode,"a"
        .word   0x11111111, 1, 2, 3
        .word   0, 0, 0, 0
        .incbin "inner.elf"
        .space  4096
        .section .rodata,"a"
        .asciz  "data"
