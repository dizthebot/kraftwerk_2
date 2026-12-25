// Stripped code for function discovery: a handler nothing calls directly, a
// jump table whose address is loaded long before the br, and a function
// reached only by a conditional tail call.
        .arch armv8.5-a+pauth
        .text
        .globl _start
_start:                                 // 0x200000
        bti     c
        bl      dispatch
        bl      tailer
        b       .

dispatch:                               // 0x200010
        bti     c
        cmp     w0, #2
        b.hi    9f
        adrp    x9, table
        add     x9, x9, :lo12:table
        mov     w8, w0
        mov     x1, x2
        mov     x3, x4
        mov     x5, x6
        mov     x7, x11
        mov     x12, x13
        mov     x14, x15
        adr     x10, 1f
        ldrb    w11, [x9, x8]
        add     x10, x10, x11, lsl #2
        br      x10                     // 0x20004c
1:      bti     j                       // 0x200050
        mov     w0, #10
        ret
2:      bti     j                       // 0x20005c
        mov     w0, #20
        ret
3:      bti     j                       // 0x200068
        mov     w0, #30
        ret
9:      mov     w0, #0                  // 0x200074
        ret

tailer:                                 // 0x20007c
        bti     c
        cbnz    x0, tailed
        mov     w0, #1
        ret
tailed:                                 // 0x20008c
        bti     c
        add     w0, w0, #1
        ret

handler:                                // 0x200098: no reference at all
        bti     c
        pacia   x30, sp
        mov     x9, x0
        add     x9, x9, #1
        str     x9, [x1]
        mov     w0, #0
        retaa

        .section .rodata,"a"
table:  .byte   0, 3, 6
