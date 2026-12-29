# A loop body behind alignment padding that spills registers below rsp+0x20:
# in ELF code that is no Win64 home area, so no function starts here.
        .intel_syntax noprefix
        .text
        .globl _start
_start: call    work
        ret
work:   sub     rsp, 40
        test    rdi, rdi
        je      2f
        .p2align 4
1:      mov     qword ptr [rsp + 16], rdi
        mov     qword ptr [rsp + 8], rsi
        call    leaf
        mov     rdi, qword ptr [rsp + 16]
        mov     rsi, qword ptr [rsp + 8]
        dec     rdi
        jne     1b
2:      add     rsp, 40
        ret
leaf:   ret
