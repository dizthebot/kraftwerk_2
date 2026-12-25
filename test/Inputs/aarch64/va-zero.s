// Code at virtual address 0 (entry `code0`), data far above. The function is
// a recognizable AArch64 prologue/body/epilogue so discovery and disassembly
// have something unambiguous at address 0.
        .text
        .globl code0
code0:
        bti     c
        mov     x0, #7
        add     x0, x0, #1
        ret
        .globl code1
code1:
        bti     c
        mov     x0, #0
        ret

        .data
        .globl datum
datum:
        .quad   0x1122334455667788
