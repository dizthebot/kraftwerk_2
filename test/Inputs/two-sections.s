# Code in two sections far apart: one image, one base.
        .text
        .globl _start
_start: call    far
        ret
        .section .far,"ax",@progbits
far:    ret
