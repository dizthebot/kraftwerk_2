# Calls written as `push next; push target; ret`, for push-call.test.
        .intel_syntax noprefix
        .text

# A callee only a pointer in writable data leads to (the resolver cannot
# know the target), and one reached directly.
        .globl twice
        .type twice, @function
twice:
        lea rax, [rdi + rdi]
        ret

# one(x) = 2 * x + 1
        .globl one
one:
        lea rax, [rip + .Lone]
        push rax
        mov rax, qword ptr [rip + fnptr]
        push rax
        ret
.Lone:
        add rax, 1
        ret

# jmpcall(x) = 2 * x + 2, through `push next; jmp [pointer]`
        .globl jmpcall
jmpcall:
        lea rax, [rip + .Ljmp]
        push rax
        jmp qword ptr [rip + fnptr]
.Ljmp:
        add rax, 2
        ret

# known(x) = 2 * x + 3: the target is a function of the image.
        .globl known
known:
        lea rax, [rip + .Lknown]
        push rax
        lea rax, [rip + twice]
        push rax
        ret
.Lknown:
        add rax, 3
        ret

# shared(x) = 4 * x + 5: two call sites, one `ret`.
        .globl shared
shared:
        lea rax, [rip + .Lsh1]
        push rax
        mov rax, qword ptr [rip + fnptr]
        push rax
        jmp .Lgadget
.Lsh1:
        mov rdi, rax
        lea rax, [rip + .Lsh2]
        push rax
        mov rax, qword ptr [rip + fnptr]
        push rax
        jmp .Lgadget
.Lsh2:
        add rax, 5
        ret
.Lgadget:
        ret

# leaf(x) = (x ^ 7) + (x ^ 7 ^ 7): a subroutine nothing names, entered from
# two places.
        .globl leaf
leaf:
        lea rax, [rip + .Lleaf1]
        push rax
        lea rax, [rip + .Lsub]
        push rax
        ret
.Lleaf1:
        mov rsi, rax
        mov rdi, rax
        lea rax, [rip + .Lleaf2]
        push rax
        lea rax, [rip + .Lsub]
        push rax
        ret
.Lleaf2:
        add rax, rsi
        ret
.Lsub:
        mov rax, rdi
        xor rax, 7
        ret

# The target comes from [[base] + 8], with the base read from memory a call may
# have written: the address depends on a call, yet the `ret` pops the pushed
# target and is no return to the caller. 2 * (2 * x) + 9
        .globl viacall
viacall:
        push rbx
        call qword ptr [rip + fnptr]
        mov rdi, rax
        mov rax, qword ptr [rip + base]
        lea rcx, [rip + .Lvia]
        push rcx
        push qword ptr [rax + 8]
        ret
.Lvia:
        add rax, 9
        pop rbx
        ret

# jumpcall(x) = 2 * x + (x & 255): one `ret` that first jumps to the code
# below, behind a loop that fills a buffer in the frame, and then calls.
        .globl jumpcall
jumpcall:
        sub rsp, 40
        lea rax, [rip + .Ljc1]
        push rax
        xor ecx, ecx
.Ljcfill:
        mov byte ptr [rsp + rcx + 16], dil
        inc rcx
        cmp rcx, 16
        jne .Ljcfill
.Ljcret:
        ret
.Ljc1:
        lea rax, [rip + .Ljc2]
        push rax
        mov rax, qword ptr [rip + fnptr]
        push rax
        jmp .Ljcret
.Ljc2:
        movzx ecx, byte ptr [rsp + 11]
        add rax, rcx
        add rsp, 40
        ret

        .data
base:
        .quad fnptr - 8
fnptr:
        .quad twice
