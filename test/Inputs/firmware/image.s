# A firmware image: code that finds its table by distance, and a table of
# function pointers that only the relocations fill in.
        .text
        .globl  _start
_start:
        lea     table(%rip), %rax
        movl    counter(%rip), %ecx
        callq   *8(%rax)
        retq
        .p2align 4
first:
        movl    $0x1111, %eax
        retq
        .p2align 4
second:
        movl    $0x2222, %eax
        retq

        .section .rodata.str,"a"
        .asciz  "in the image"

        .data
        .p2align 3
        .globl  table
table:
        .quad   first
        .quad   second
        .bss
        .p2align 3
counter:
        .zero   0x3000
