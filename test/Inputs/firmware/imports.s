# A shared object with an imported function and data, a defined symbol in the
# GOT and the address of one in data.
        .text
        .globl  api
        .type   api, @function
api:
        callq   *imported@GOTPCREL(%rip)
        movq    own@GOTPCREL(%rip), %rax
        retq
        .type   own, @function
        .globl  own
own:
        retq
        .data
        .p2align 3
        .quad   own
