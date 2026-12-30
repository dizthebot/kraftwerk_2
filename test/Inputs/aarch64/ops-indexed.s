// Handlers stored to and called through elements of tables, at an index
// known only at run time.
        .text
        .globl _start
_start: bl      s_two
        bl      s_field
        bl      s_five
        bl      s_param
        bl      s_string
        bl      s_step
        bl      c_two
        bl      c_field
        bl      c_other
        bl      c_reload
        ret
        .balign 256
s_two:  cbz     x1, 1f          // two[x0] = h1 or h2, by branches
        adr     x8, h1
        b       2f
1:      adr     x8, h2
2:      adrp    x9, two
        add     x9, x9, :lo12:two
        str     x8, [x9, x0, lsl #3]
        ret
        .balign 256
s_field:                        // recs[x0].fn = h1 or h2, by csel
        adr     x8, h1
        adr     x10, h2
        cmp     x1, #0
        csel    x8, x8, x10, eq
        adrp    x9, recs
        add     x9, x9, :lo12:recs
        mov     w11, #24
        madd    x9, x0, x11, x9
        str     x8, [x9, #16]
        ret
        .balign 256
s_five: adr     x8, h1          // one of five: too many to follow
        cbz     x1, 1f
        adr     x8, h2
        cbz     x2, 1f
        adr     x8, h3
        cbz     x3, 1f
        adr     x8, h4
        cbz     x4, 1f
        adr     x8, h5
1:      adrp    x9, five
        str     x8, [x9, :lo12:five]
        ret
        .balign 256
s_param:                        // the parameter on one path: not known
        cbz     x1, 1f
        adr     x2, h1
1:      adrp    x9, param
        add     x9, x9, :lo12:param
        str     x2, [x9, x0, lsl #3]
        ret
        .balign 256
s_string:                       // a string in the code is no function
        adr     x8, msg
        adrp    x9, text
        str     x8, [x9, :lo12:text]
        ret
        .balign 256
s_step: adrp    x9, step        // a stepped address: no known slot
        add     x9, x9, :lo12:step
        adr     x8, h1
1:      str     x8, [x9], #8
        subs    x0, x0, #1
        b.ne    1b
        ret
        .balign 256
c_two:  adrp    x9, two
        add     x9, x9, :lo12:two
        ldr     x8, [x9, x0, lsl #3]
        br      x8
        .balign 256
c_field:
        adrp    x9, recs
        add     x9, x9, :lo12:recs
        mov     w11, #24
        madd    x9, x0, x11, x9
        ldr     x8, [x9, #16]
        br      x8
        .balign 256
c_other:                        // another field of the same records
        adrp    x9, recs
        add     x9, x9, :lo12:recs
        mov     w11, #24
        madd    x9, x0, x11, x9
        ldr     x8, [x9, #8]
        br      x8
        .balign 256
c_reload:                       // the first element, at no index
        adrp    x9, two
        ldr     x8, [x9, :lo12:two]
        br      x8
        .balign 256
h1:     mov     w0, #1
        ret
        .balign 16
h2:     mov     w0, #2
        ret
        .balign 16
h3:     mov     w0, #3
        ret
        .balign 16
h4:     mov     w0, #4
        ret
        .balign 16
h5:     mov     w0, #5
        ret
        .balign 16
msg:    .asciz  "a message that is kept in the code"
        .bss
        .balign 4096
two:    .zero   256
recs:   .zero   256
five:   .zero   256
param:  .zero   256
text:   .zero   256
step:   .zero   256
