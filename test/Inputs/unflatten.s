# Control-flow flattening for unflatten.test. Every flat_* function is
#   for (i = 0, s = 0; i < (n & 15); ++i) s += i * i;  return s;
# with its edges replaced by `state = K; goto dispatcher`.
        .intel_syntax noprefix
        .text

# The state in a register that is saved around the dispatch, so the stack
# pointer differs between the dispatcher and the code; computed constants;
# an unknown state falls through to the first block.
        .globl flat_reg
flat_reg:
        and edi, 15
        push rax
        pushfq
        mov eax, 0x11
        xor eax, 0x11
        jmp .Lr_disp
.Lr_disp:
        cmp eax, 2
        jne 1f
        popfq
        pop rax
        jmp .Lr_body
1:      cmp eax, 1
        jne 1f
        popfq
        pop rax
        jmp .Lr_head
1:      cmp eax, 3
        jne 1f
        popfq
        pop rax
        jmp .Lr_exit
1:      cmp eax, 0
        jne .Lr_entry
        popfq
        pop rax
.Lr_entry:
        xor ecx, ecx
        xor edx, edx
        push rax
        pushfq
        mov eax, 1
        jmp .Lr_disp
.Lr_head:
        cmp ecx, edi
        jae 1f
        push rax
        pushfq
        mov eax, 5
        sub eax, 3
        jmp .Lr_disp
1:      push rax
        pushfq
        mov eax, 3
        jmp .Lr_disp
.Lr_body:
        mov eax, ecx
        imul eax, ecx
        add edx, eax
        inc ecx
        push rax
        pushfq
        mov eax, 1
        jmp .Lr_disp
.Lr_exit:
        mov eax, edx
        ret

# The state in a stack slot, with a shared block that jumps back to the
# dispatcher, and the next state of the loop head chosen by cmov.
        .globl flat_mem
flat_mem:
        push rbp
        mov rbp, rsp
        sub rsp, 32
        and edi, 15
        mov dword ptr [rbp - 4], 0x3a7f1021
.Lm_disp:
        mov eax, dword ptr [rbp - 4]
        cmp eax, 0x3a7f1021
        je .Lm_entry
        cmp eax, 0x77120001
        je .Lm_head
        cmp eax, 0x0badc0de
        je .Lm_body
        cmp eax, 0x5eed5eed
        je .Lm_exit
        jmp .Lm_back
.Lm_entry:
        mov dword ptr [rbp - 8], 0
        mov dword ptr [rbp - 12], 0
        mov dword ptr [rbp - 4], 0x77120001
        jmp .Lm_back
.Lm_head:
        mov eax, 0x5eed5eed
        mov ecx, 0x0badc0de
        cmp dword ptr [rbp - 8], edi
        cmovb eax, ecx
        mov dword ptr [rbp - 4], eax
        jmp .Lm_back
.Lm_body:
        mov eax, dword ptr [rbp - 8]
        imul eax, eax
        add dword ptr [rbp - 12], eax
        inc dword ptr [rbp - 8]
        mov dword ptr [rbp - 4], 0x77120001
.Lm_back:
        jmp .Lm_disp
.Lm_exit:
        mov eax, dword ptr [rbp - 12]
        leave
        ret

# The dispatcher is a jump table.
        .globl flat_table
flat_table:
        and edi, 15
        xor r8d, r8d
.Lt_disp:
        cmp r8d, 3
        ja .Lt_exit
        lea r9, [rip + .Ltable]
        movsxd r10, dword ptr [r9 + 4 * r8]
        add r10, r9
        jmp r10
.Lt_entry:
        xor ecx, ecx
        xor edx, edx
        mov r8d, 1
        jmp .Lt_disp
.Lt_head:
        mov r8d, 3
        mov eax, 2
        cmp ecx, edi
        cmovb r8d, eax
        jmp .Lt_disp
.Lt_body:
        mov eax, ecx
        imul eax, ecx
        add edx, eax
        inc ecx
        mov r8d, 1
        jmp .Lt_disp
.Lt_exit:
        mov eax, edx
        xor r9d, r9d
        xor r10d, r10d
        ret

# Not flattened: a loop counter compared twice is no dispatcher.
        .globl counter
counter:
        and edi, 15
        xor eax, eax
        xor ecx, ecx
1:      cmp ecx, edi
        jae 3f
        cmp ecx, 7
        je 2f
        add eax, ecx
2:      inc ecx
        jmp 1b
3:      ret

        .section .rodata
        .p2align 2
.Ltable:
        .long .Lt_entry - .Ltable
        .long .Lt_head - .Ltable
        .long .Lt_body - .Ltable
        .long .Lt_exit - .Ltable
