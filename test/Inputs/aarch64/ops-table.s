# An ops table in BSS (zero in the file): init stores a handler's address
# into a slot, a dispatcher loads it and calls it. The target is knowable
# only from the store, not from the (empty) slot.
        .text
        .globl _start
_start: bl      init
        bl      dispatch
        ret
init:   adrp    x1, handler
        add     x1, x1, :lo12:handler
        adrp    x0, ops
        str     x1, [x0, :lo12:ops]
        adrp    x1, other
        add     x1, x1, :lo12:other
        str     x1, [x0, :lo12:ops+8]
        ret
dispatch:
        adrp    x0, ops
        ldr     x9, [x0, :lo12:ops]
        cbz     x9, 1f
        blr     x9
1:      ret
handler:
        mov     w0, #11
        ret
other:  mov     w0, #22
        ret
        .bss
        .balign 8
        .globl ops
ops:    .zero   64
