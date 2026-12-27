# rax: a scratch value on one way to the tail call, as it came in on the other.
        .globl scratch_rax
scratch_rax:
        testl %esi, %esi
        je 1f
        movq 8(%rdi), %rax
        movq %rax, (%rdi)
1:      movl $5, %esi
        jmp sink@PLT
