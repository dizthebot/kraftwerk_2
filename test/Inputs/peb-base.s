# Calls through a pointer found from the image base in the process
# environment block, for peb-base.test.
        .intel_syntax noprefix
        .text
        .globl twice
        .type twice, @function
twice:
        lea rax, [rcx + rcx]
        ret

# [[gs:0x60] + 0x10] is the image base; the pointer to the callee lies at a
# constant offset from it (make-pe-from-elf.py puts the base 64 KiB below the
# first segment, here at 0x1f0000). `push next; push target; ret`.
        .globl peb_call
        .type peb_call, @function
peb_call:
        lea rax, [rip + .Lnext]
        push rax
        mov eax, 0x60
        mov rax, qword ptr gs:[rax]
        mov rax, qword ptr [rax + 0x10]
        add rax, OFFSET slot - 0x1f0000
        push qword ptr [rax]
        ret
.Lnext:
        add rax, 1
        ret

# Another field of the block stays a load.
        .globl peb_other
        .type peb_other, @function
peb_other:
        mov rax, qword ptr gs:[0x60]
        mov rax, qword ptr [rax + 0x18]
        ret

        .section .rodata
slot:
        .quad twice
