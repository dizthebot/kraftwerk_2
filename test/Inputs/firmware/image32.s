# The table of image.s with 32-bit pointers.
        .text
        .globl  _start
_start:
        retl
        .p2align 4
first:
        retl
        .data
        .long   first
        .long   _start
