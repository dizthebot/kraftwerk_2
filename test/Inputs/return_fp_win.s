# Results in xmm0 on Win64 as MSVC writes them (return-fp-win.test).
    .intel_syntax noprefix
    .text
# double by_kind(const void *p, int kind) of a double, a float or an int: the
# float is widened with a packed instruction.
    .globl by_kind
by_kind:
    sub rsp, 0x28
    movzx eax, dl
    cmp eax, 1
    je 1f
    cmp eax, 2
    je 2f
    movsd xmm0, qword ptr [rcx]
    add rsp, 0x28
    ret
1:  movss xmm0, dword ptr [rcx]
    cvtps2pd xmm0, xmm0
    add rsp, 0x28
    ret
2:  movd xmm0, dword ptr [rcx]
    cvtdq2pd xmm0, xmm0
    add rsp, 0x28
    ret
# An integer result; xmm0 is scratch.
    .globl count
count:
    movsd xmm0, qword ptr [rcx]
    addsd xmm0, xmm0
    movsd qword ptr [rcx], xmm0
    mov rax, qword ptr [rcx + 8]
    ret
    .globl start
start:
    call by_kind
    call count
    ret
