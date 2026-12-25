// Firmware: strings and data in the segment of the code.
        .section .fw,"awx",@progbits
        .globl  _start
_start:
        stp     x29, x30, [sp, #-16]!
        adr     x0, aligned
        bl      logmsg
        adr     x0, unaligned
        bl      logmsg
        adr     x0, blob
        bl      logmsg
        adr     x0, numbers
        bl      logmsg
        adr     x0, callback
        bl      logmsg
        ldp     x29, x30, [sp], #16
        ret
logmsg:
        ldrb    w1, [x0]
        adr     x2, sink
        strb    w1, [x2]
        ret
callback:
        mov     w0, #7
        ret
        .p2align 2
sink:   .word   0
        .byte   1, 2
unaligned:
        .asciz  "64-bit guest vectors"
        .p2align 2
aligned:
        .asciz  "panic: %s"
        .p2align 2
numbers:
        .word   30, 0, 4
        .p2align 2
        .byte   0xff
blob:   .byte   0x90, 0x91, 0x92, 0
