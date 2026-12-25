        .text
        .globl _start
_start:
        bti c
        bl handler
        ret
        .section .rocode,"ax"
        .globl handler
h0:
        bti c
        mov x0, #0
        ret
h1:
        bti c
        mov x0, #1
        ret
h2:
        bti c
        mov x0, #2
        ret
h3:
        bti c
        mov x0, #3
        ret
h4:
        bti c
        mov x0, #4
        ret
h5:
        bti c
        mov x0, #5
        ret
h6:
        bti c
        mov x0, #6
        ret
h7:
        bti c
        mov x0, #7
        ret
h8:
        bti c
        mov x0, #8
        ret
h9:
        bti c
        mov x0, #9
        ret
h10:
        bti c
        mov x0, #10
        ret
h11:
        bti c
        mov x0, #11
        ret
handler:
        bti c
        mov x0, #42
        ret
        .space 4096, 0
        .section .rodata,"a"
 msg: .asciz "read only data not code"
        .space 4096, 0
