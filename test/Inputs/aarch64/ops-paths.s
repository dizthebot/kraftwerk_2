// Calls through a slot of an ops table where a scan in address order gets
// the register wrong: only d_agree, d_post and d_saved read a known slot,
// and d_index an element of the table.
        .text
        .globl _start
_start: bl      init
        bl      d_branch
        bl      d_call
        bl      d_pair
        bl      d_word
        bl      d_index
        bl      d_agree
        bl      d_post
        bl      d_saved
        bl      s_bad
        ret
        .balign 256
init:   adrp    x0, ops
        add     x0, x0, :lo12:ops
        adrp    x1, handler
        add     x1, x1, :lo12:handler
        str     x1, [x0]
        adrp    x1, other
        add     x1, x1, :lo12:other
        str     x1, [x0, #8]
        ret
        .balign 256
d_branch:                       // the parameter x1 on one path
        cbz     x0, 1f
        mov     x9, x1
        b       2f
1:      adrp    x8, ops
        ldr     x9, [x8, :lo12:ops]
2:      br      x9
        .balign 256
d_call: adrp    x8, ops         // the call overwrites x9
        ldr     x9, [x8, :lo12:ops]
        bl      handler
        br      x9
        .balign 256
d_pair: adrp    x8, ops         // the second register of a pair
        ldr     x9, [x8, :lo12:ops]
        ldp     x10, x9, [x0]
        br      x9
        .balign 256
d_word: adrp    x8, ops         // writing w9 writes x9
        ldr     x9, [x8, :lo12:ops]
        ldr     w9, [x0]
        br      x9
        .balign 256
d_index:                        // an index register
        adrp    x8, ops
        add     x8, x8, :lo12:ops
        ldr     x9, [x8, x1, lsl #3]
        br      x9
        .balign 256
d_agree:                        // the same slot on both paths
        adrp    x8, ops
        cbz     x0, 1f
        ldr     x9, [x8, :lo12:ops]
        b       2f
1:      ldr     x9, [x8, :lo12:ops]
2:      br      x9
        .balign 256
d_post: adrp    x8, ops         // post-indexed: reads ops, not ops+8
        add     x8, x8, :lo12:ops
        ldr     x9, [x8], #8
        br      x9
        .balign 256
d_saved:                        // x19 survives the call
        adrp    x19, ops
        bl      handler
        ldr     x9, [x19, :lo12:ops]
        br      x9
        .balign 256
s_bad:  adrp    x0, ops         // not stores to ops: x0 is the call's result,
        add     x0, x0, :lo12:ops
        adrp    x19, other
        add     x19, x19, :lo12:other
        bl      handler
        str     x19, [x0]
        adrp    x2, ops         // and here only the table is known
        add     x2, x2, :lo12:ops
        str     x19, [x2, x1, lsl #3]
        ret
        .balign 256
handler:
        mov     w0, #11
        ret
        .balign 256
other:  mov     w0, #22
        ret
        .bss
        .balign 4096
ops:    .zero   64
