# float copied(double d) { return (float)d; }, as a compiler ends a function that
# kept its result in another register (return-fp.test).
    .intel_syntax noprefix
    .text
    .globl copied
    .type copied, @function
copied:
    xorps xmm1, xmm1
    cvtsd2ss xmm1, xmm0
    ucomisd xmm0, xmm0
    jp 1f
    movaps xmm0, xmm1
    ret
1:  movss xmm1, dword ptr [rip + 2f]
    movaps xmm0, xmm1
    ret
2:  .long 0x7f800000
    .size copied, .-copied
