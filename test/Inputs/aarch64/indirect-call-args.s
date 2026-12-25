        .arch armv8.5-a+pauth
        .text
        .globl _start
_start:
        bti     c
        bl      invoke
        b       .

// A function pointer comes from one call and is kept in a callee-saved
// register; a second call clobbers the caller-saved argument registers without
// defining x0, so x0 reads as poison at the indirect call while x1..x3 hold
// real arguments. A lifter that stops at the first unset register drops every
// argument; the fix keeps them through the last set register.
invoke:
        bti     c
        pacia   x30, sp
        stp     x29, x30, [sp, #-32]!
        mov     x29, sp
        bl      get_fp          // function pointer -> x19
        mov     x19, x0
        bl      clobber         // defines no argument register; x0 left poison
        mov     x1, #0
        add     x2, sp, #16     // a buffer on the stack
        mov     x3, #1
        blr     x19             // x0 unset, x1=0, x2=buffer, x3=1
        ldp     x29, x30, [sp], #32
        autiasp
        ret

get_fp:
        bti     c
        adr     x0, target
        ret
clobber:
        bti     c
        mov     x9, #7          // touches only a scratch register
        ret
target:
        bti     c
        mov     x0, xzr
        ret
