# A literal pool embedded in code: a 16-byte vector constant, an 8-byte
# pointer and a 4-byte word, all loaded PC-relative and sitting after the ret.
# A linear reader used to decode these bytes as instructions.
        .text
        .globl  handler
handler:
        ldr     q0, Lvec
        ldr     x1, Lptr
        ldr     w2, Lword
        ret
        .p2align 4
Lvec:
        .octa   0x0f0e0d0c0b0a09080706050403020100
Lptr:
        .quad   0xdeadbeefcafef00d
Lword:
        .word   0x11223344
