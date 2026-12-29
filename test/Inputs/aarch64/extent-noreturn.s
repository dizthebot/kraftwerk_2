# `check` ends in a call of `panic`, which never returns; `next` follows
# without padding.
        .text
        .globl _start
_start: stp     x29, x30, [sp, #-16]!
        bl      check
        bl      next
        bl      other
        ldp     x29, x30, [sp], #16
        ret
check:  stp     x29, x30, [sp, #-16]!
        cmp     w0, #7
        b.hi    1f
        ldp     x29, x30, [sp], #16
        ret
1:      bl      panic
next:   stp     x29, x30, [sp, #-16]!
        add     x0, x0, #1
        add     x0, x0, #2
        add     x0, x0, #3
        ldp     x29, x30, [sp], #16
        ret
panic:  stp     x29, x30, [sp, #-16]!
2:      wfe
        b       2b
other:  add     x0, x0, #4
        ret
