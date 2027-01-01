        .arch armv8-a
        .text
// Each takes x0 = a pointer into normal-world shared memory (the tainted
// input region). These model the two QSEE TA bug classes: a double-fetch of a
// validated length, and a copy of attacker bytes past a fixed buffer.

        .globl dfetch
dfetch:                                 // double-fetch: re-read len after check
        ldr     w2, [x0, #0x18]         // read the length
        cmp     w2, #0x401              // validate it (< 0x401)
        b.hs    1f
        ldr     w3, [x0, #0x18]         // re-read it (TOCTOU) and use it
        mov     w0, w3
        ret
1:      mov     w0, #0
        ret

        .globl nofetch
nofetch:                                // reads the length once: no re-read
        ldr     w2, [x0, #0x18]
        cmp     w2, #0x401
        b.hs    1f
        mov     w0, w2                  // uses the value already read
        ret
1:      mov     w0, #0
        ret

        .globl copyin
copyin:                                 // overflow: n attacker bytes into buf[0x40]
        sub     sp, sp, #0xa0
        add     x9, sp, #0              // buf
        mov     x8, #0
        str     x8, [x9, #0]            // clear 64 bytes -> capacity 0x40
        str     x8, [x9, #8]
        str     x8, [x9, #16]
        str     x8, [x9, #24]
        str     x8, [x9, #32]
        str     x8, [x9, #40]
        str     x8, [x9, #48]
        str     x8, [x9, #56]
        ldr     w10, [x0, #0]           // n (attacker-controlled)
        add     x13, x0, #8             // source = shared + 8
        mov     x11, #0
2:      cmp     x11, x10
        b.hs    3f
        ldrb    w12, [x13, x11]         // shared[8 + i]
        strb    w12, [x9, x11]          // buf[i] = ...  (no clamp to 0x40)
        add     x11, x11, #1
        b       2b
3:      add     sp, sp, #0xa0
        ret

        .globl copyin_stp
copyin_stp:                             // same overflow, but the clear uses stp
        sub     sp, sp, #0xa0
        add     x9, sp, #0              // buf
        mov     x8, #0
        stp     x8, x8, [x9, #0]        // clear 64 bytes with paired stores
        stp     x8, x8, [x9, #16]       // -> capacity 0x40, only if both stp
        stp     x8, x8, [x9, #32]       //    halves are seen as one fill
        stp     x8, x8, [x9, #48]
        ldr     w10, [x0, #0]           // n (attacker-controlled)
        add     x13, x0, #8             // source = shared + 8
        mov     x11, #0
7:      cmp     x11, x10
        b.hs    8f
        ldrb    w12, [x13, x11]         // shared[8 + i]
        strb    w12, [x9, x11]          // buf[i] = ...  (no clamp to 0x40)
        add     x11, x11, #1
        b       7b
8:      add     sp, sp, #0xa0
        ret

        .globl safecopy
safecopy:                               // the same copy, clamped to the buffer
        sub     sp, sp, #0xa0
        add     x9, sp, #0
        mov     x8, #0
        str     x8, [x9, #0]
        str     x8, [x9, #8]
        str     x8, [x9, #16]
        str     x8, [x9, #24]
        str     x8, [x9, #32]
        str     x8, [x9, #40]
        str     x8, [x9, #48]
        str     x8, [x9, #56]
        ldr     w10, [x0, #0]
        cmp     w10, #0x40
        b.ls    4f
        mov     w10, #0x40              // clamp n to the capacity
4:      add     x13, x0, #8
        mov     x11, #0
5:      cmp     x11, x10
        b.hs    6f
        ldrb    w12, [x13, x11]
        strb    w12, [x9, x11]
        add     x11, x11, #1
        b       5b
6:      add     sp, sp, #0xa0
        ret
