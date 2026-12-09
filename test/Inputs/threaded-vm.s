# A tiny threaded VM for test/Service/vm-handlers.test: rsi = context,
# r10 = virtual instruction pointer, 9-byte instructions (opcode byte, then
# a 64-bit operand); each handler ends in the dispatch through a table of
# int32 offsets from the table.
        .intel_syntax noprefix
        .text

        .globl vm_add
vm_add:                                 # ctx[8] += operand
        mov rax, qword ptr [r10 + 1]
        add qword ptr [rsi + 8], rax
        add r10, 9
        jmp dispatch_add
dispatch_add:
        movzx eax, byte ptr [r10]
        lea rdx, [rip + vm_table]
        movsxd rax, dword ptr [rdx + rax * 4]
        add rax, rdx
        jmp rax

        .globl vm_xor
vm_xor:                                 # ctx[16] ^= operand
        mov rax, qword ptr [r10 + 1]
        xor qword ptr [rsi + 16], rax
        add r10, 9
        movzx eax, byte ptr [r10]
        lea rdx, [rip + vm_table]
        movsxd rax, dword ptr [rdx + rax * 4]
        add rax, rdx
        jmp rax

        .globl vm_add2
vm_add2:                                # vm_add again, other registers
        mov rcx, qword ptr [r10 + 1]
        add qword ptr [rsi + 8], rcx
        lea r10, [r10 + 9]
        movzx ecx, byte ptr [r10]
        lea rdx, [rip + vm_table]
        movsxd rcx, dword ptr [rdx + rcx * 4]
        add rcx, rdx
        jmp rcx

        .globl vm_add3
vm_add3:                                # vm_add through x + y = (x ^ y) + 2 * (x & y)
        mov rax, qword ptr [r10 + 1]
        mov rcx, qword ptr [rsi + 8]
        mov rdx, rax
        xor rdx, rcx
        and rax, rcx
        lea rax, [rdx + rax * 2]
        mov qword ptr [rsi + 8], rax
        add r10, 9
        movzx ecx, byte ptr [r10]
        lea rdx, [rip + vm_table]
        movsxd rcx, dword ptr [rdx + rcx * 4]
        add rcx, rdx
        jmp rcx

        .section .rodata
        .p2align 2
        .globl vm_table
vm_table:
        .long vm_add - vm_table
        .long vm_xor - vm_table
        .long vm_add2 - vm_table
        .long vm_add3 - vm_table
        .long 0x7ffffff0                # not code: the table ends
