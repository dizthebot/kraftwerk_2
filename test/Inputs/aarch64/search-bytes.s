// Known byte layout for the search_bytes regression test. Each function
// starts with `bti c` (5f 24 03 d5), so that four-byte pattern must be found
// at every start and nowhere else; a mis-tokenizer that collapsed it to the
// two outer bytes 5f..d5 would match inside `ret` (c0 03 5f d6) instead.
        .text
        .globl a, b, c
a:      bti     c
        mov     x0, #1
        ret
b:      bti     c
        mov     x0, #2
        ret
c:      bti     c
        movz    x0, #0x3344
        movk    x0, #0x1122, lsl #16
        ret
