# A threaded VM with a rolling key for test/Service/vm-handlers.test:
# rsi = context, r10 = instruction pointer, the key at ctx+0x40; 16-byte
# instructions: an operand minus the key, then the next opcode xor the key.
# kadd_a and kadd_b are one operation with two key updates.
        .intel_syntax noprefix
        .text

        .globl kadd_a
kadd_a:                                 # ctx[8] += operand; key = ror(key, 7)
        mov rax, qword ptr [r10]
        sub rax, qword ptr [rsi + 0x40]
        add qword ptr [rsi + 8], rax
        ror qword ptr [rsi + 0x40], 7
        add r10, 16
        mov eax, dword ptr [r10 + 8]
        xor eax, dword ptr [rsi + 0x40]
        lea rdx, [rip + kvm_table]
        movsxd rax, dword ptr [rdx + rax * 4]
        add rax, rdx
        jmp rax

        .globl kadd_b
kadd_b:                                 # ctx[8] += operand; key ^= 0x1234
        mov rcx, qword ptr [rsi + 0x40]
        mov rax, qword ptr [r10]
        sub rax, rcx
        add qword ptr [rsi + 8], rax
        xor rcx, 0x1234
        mov qword ptr [rsi + 0x40], rcx
        add r10, 16
        mov eax, dword ptr [r10 + 8]
        xor eax, ecx
        lea rdx, [rip + kvm_table]
        movsxd rax, dword ptr [rdx + rax * 4]
        add rax, rdx
        jmp rax

        .globl kxor
kxor:                                   # ctx[16] ^= operand; key = ror(key, 7)
        mov rax, qword ptr [r10]
        sub rax, qword ptr [rsi + 0x40]
        xor qword ptr [rsi + 16], rax
        ror qword ptr [rsi + 0x40], 7
        add r10, 16
        mov eax, dword ptr [r10 + 8]
        xor eax, dword ptr [rsi + 0x40]
        lea rdx, [rip + kvm_table]
        movsxd rax, dword ptr [rdx + rax * 4]
        add rax, rdx
        jmp rax

        .section .rodata
        .p2align 2
        .globl kvm_table
kvm_table:
        .long kadd_a - kvm_table
        .long kadd_b - kvm_table
        .long kxor - kvm_table
        .long 0x7ffffff0
