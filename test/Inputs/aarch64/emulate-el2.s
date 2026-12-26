// A small EL2 leaf for the AArch64 emulator: it signs its return address
// (pacia / retaa), reads an EL2 system register the way the firmware does
// (SCTLR_EL2, which Unicorn traps at its default EL1), and returns the sum of
// its first two arguments plus that register, storing the result through its
// third argument. The emulator must run the PAC round-trip, satisfy the EL2
// read, honour the AAPCS64 argument registers and detect the return.
        .arch armv8.3-a
        .text
        .globl compute
compute:
        bti     c
        pacia   x30, sp
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        add     x0, x0, x1          // x0 = a + b
        mrs     x9, SCTLR_EL2       // EL2 read -> 0 via the sysreg hook
        add     x0, x0, x9
        str     x0, [x2]            // write the result through arg 3
        ldp     x29, x30, [sp], #16
        retaa                       // authenticated return
