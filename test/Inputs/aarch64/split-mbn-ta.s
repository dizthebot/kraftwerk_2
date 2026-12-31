// A minimal trustlet-shaped AArch64 image for the split-MBN loader test: a
// code segment with one function that returns, and a string in a separate
// read-only data segment, so the merge must place more than one .bNN.
        .text
        .globl entry
entry:  adrp    x0, marker
        add     x0, x0, :lo12:marker
        mov     w1, #7
        ret
        .section .rodata, "a"
        .globl marker
marker: .asciz  "split-mbn-marker"
