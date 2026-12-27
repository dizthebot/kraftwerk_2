// Calls after calls (our own code): the argument registers an unknown callee
// leaves behind are no arguments of the next call.
    .text
    .globl twice
    .type twice, %function
twice:                          // fill(buf, n); fill(buf2, n);
    stp x29, x30, [sp, #-80]!
    str x19, [sp, #16]
    mov x19, x0
    add x0, sp, #32
    mov x1, x19
    bl unknown
    add x0, sp, #56
    mov x1, x19
    bl unknown
    ldr x0, [sp, #32]
    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #80
    ret
    .size twice, .-twice

    .globl looped
    .type looped, %function
looped:                         // do unknown(buf, n); while (--n);
    stp x29, x30, [sp, #-64]!
    str x19, [sp, #16]
    mov x19, x0
1:  add x0, sp, #32
    mov x1, x19
    bl unknown
    subs x19, x19, #1
    b.ne 1b
    ldr x0, [sp, #32]
    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #64
    ret
    .size looped, .-looped

    .globl fp_used
    .type fp_used, %function
fp_used:                        // *out = unknown(buf) + 1.0;
    stp x29, x30, [sp, #-32]!
    str x19, [sp, #16]
    mov x19, x0
    add x0, sp, #24
    bl unknown
    fmov d1, #1.0
    fadd d0, d0, d1
    str d0, [x19]
    ldr x0, [sp, #24]
    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #32
    ret
    .size fp_used, .-fp_used

    .globl fp_passed
    .type fp_passed, %function
fp_passed:                      // takes_double(buf, unknown(n));
    stp x29, x30, [sp, #-32]!
    bl unknown
    add x0, sp, #16
    bl takes_double
    ldr x0, [sp, #16]
    ldp x29, x30, [sp], #32
    ret
    .size fp_passed, .-fp_passed

    .globl takes_double
    .type takes_double, %function
takes_double:
    fadd d0, d0, d0
    str d0, [x0]
    ret
    .size takes_double, .-takes_double

    .globl unknown
    .type unknown, %function
unknown:                        // jumps through a pointer: nothing known
    adrp x16, slot
    ldr x16, [x16, :lo12:slot]
    br x16
    .size unknown, .-unknown

    .data
    .balign 8
slot: .quad 0
