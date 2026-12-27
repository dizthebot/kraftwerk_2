// A relocatable AArch64 object (as a kernel module .ko is): sections are
// unplaced (sh_addr 0) and calls / data references go through RELA
// relocations. Exercises R_AARCH64_CALL26 to an undefined extern and the
// adrp + add page/lo12 pair to a defined global. Our own code, no third-party
// material.
        .text
        .globl  modfn
        .type   modfn, %function
modfn:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        mov     x0, #64
        bl      __kmalloc            // R_AARCH64_CALL26, undefined extern
        ldp     x29, x30, [sp], #16
        ret
        .size   modfn, .-modfn

        .globl  readg
        .type   readg, %function
readg:
        adrp    x0, gvar            // R_AARCH64_ADR_PREL_PG_HI21
        add     x0, x0, :lo12:gvar  // R_AARCH64_ADD_ABS_LO12_NC
        ldr     x0, [x0]
        ret
        .size   readg, .-readg

        .data
        .globl  gvar
        .type   gvar, %object
        .size   gvar, 8
gvar:
        .xword  0x1122334455667788
