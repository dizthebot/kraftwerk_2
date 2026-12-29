# A switch in a loop: the table's address is set before the loop (adrp +
# add, spread over other code), its cases are relative to an adr at the br.
        .text
        .globl _start
_start: stp     x29, x30, [sp, #-16]!
        bl      loop
        bl      merged
        ldp     x29, x30, [sp], #16
        ret
loop:   mov     x8, xzr
        adrp    x9, tab1
        mov     x10, x0
        add     x9, x9, :lo12:tab1
        b       3f
L1:     mov     x12, #11
2:      str     x12, [x10], #8
        add     x8, x8, #1
3:      cmp     x8, #3
        b.eq    9f
        cmp     w8, #2
        b.hi    9f
        and     x12, x8, #0xffffffff
L4:     adr     x13, L4
        ldrsw   x14, [x9, x12, lsl #2]
        add     x13, x13, x14
        br      x13
L5:     mov     x12, #22
        b       2b
L6:     mov     x12, #33
        b       2b
9:      ret
# Two ways into the loop with a different table each: neither is taken for
# the table.
merged: mov     x8, xzr
        adrp    x9, tab2
        add     x9, x9, :lo12:tab2
        cbz     x1, 3f
        adrp    x9, tab3
        add     x9, x9, :lo12:tab3
        b       3f
2:      add     x8, x8, #1
3:      cmp     w8, #1
        b.hi    9f
M4:     adr     x13, M4
        ldrsw   x14, [x9, x8, lsl #2]
        add     x13, x13, x14
        br      x13
9:      ret
M5:     mov     x0, #44
        b       2b
M6:     mov     x0, #55
        b       2b
        .section .rodata
        .p2align 2
tab1:   .word   L1 - L4, L5 - L4, L6 - L4
tab2:   .word   M5 - M4, M6 - M4
tab3:   .word   M6 - M4, M5 - M4
