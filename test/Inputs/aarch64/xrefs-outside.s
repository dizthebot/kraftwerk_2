// References from code no function is known for, in a segment with data.
        .section .fw,"awx",@progbits
        .globl  _start
_start:
        adr     x8, callback
        str     x8, [x19]
        ret
vector:                                 // 0x20000c: nothing calls it
        adr     x0, near
        bl      report
        adrp    x1, far
        nop
        add     x1, x1, :lo12:far
        b       report
        .globl  callback
callback:                               // 0x200024
        mov     w0, #7
        ret
        .globl  report
        .type   report, %function
report:                                 // 0x20002c
        ret
        .p2align 3
table:  .quad   report                  // 0x200030
near:   .asciz  "near vectors"          // 0x200038
        .p2align 12
far:    .asciz  "far away"              // 0x201000
