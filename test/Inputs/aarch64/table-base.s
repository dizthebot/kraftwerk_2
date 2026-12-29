# A jump table nothing bounds or resolves (its address is an argument). The
# adr its offsets are added to is the first case, right behind the br: a
# place in this function, not a pointer to another one.
        .text
        .globl _start
_start: stp     x29, x30, [sp, #-16]!
        bl      dispatch
        ldp     x29, x30, [sp], #16
        ret
dispatch:
        adr     x8, 1f
        ldrb    w10, [x1, x0]
        add     x8, x8, x10, lsl #2
        br      x8
1:      mov     x0, #11
        ret
        mov     x0, #22
        ret
