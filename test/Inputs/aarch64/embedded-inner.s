// A position-independent program that firmware packs in a read-only segment.
        .text
        .globl  _start
_start:
        bti     c
        stp     x29, x30, [sp, #-16]!
        adrp    x0, greeting
        add     x0, x0, :lo12:greeting
        bl      log_it
        adrp    x8, table
        ldr     x8, [x8, :lo12:table]
        blr     x8
        ldp     x29, x30, [sp], #16
        ret
log_it:
        bti     c
        adrp    x1, sink
        strb    w0, [x1, :lo12:sink]
        ret
handler:
        bti     c
        mov     w0, #42
        ret
        .rept   60
        bti     c
        ret
        .endr
        .section .rodata,"a"
        .asciz  "padding"
greeting:
        .asciz  "hello from inside"
        .section .data.rel.ro,"aw"
        .p2align 3
table:  .quad   handler
        .bss
sink:   .zero   16
