# A compiler that sees the whole program keeps values in volatile registers
# its callees do not touch (test/Lift/abi.test).
        .intel_syntax noprefix
        .text

# Writes rax only.
        .globl leaf3
        .type leaf3, @function
leaf3:
        lea rax, [rdi + 2*rdi]
        ret

# kept(x) = 9 * x + (x ^ 5): r11 and r9 live across the calls of a loop.
        .globl kept
        .type kept, @function
kept:
        mov r11, rdi
        xor r11, 5
        mov r9d, 2
.Lnext:
        call leaf3
        mov rdi, rax
        dec r9d
        jne .Lnext
        add rax, r11
        ret

# carry(x) = 3 * x + (x < 9): the carry flag survives the call.
        .globl carry
        .type carry, @function
carry:
        cmp rdi, 9
        call leaf3
        adc rax, 0
        ret
