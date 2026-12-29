# Firmware-style code: linked into one read-write-execute segment, with its
# literal pools and jump tables between the functions.
        .section .fw, "awx", @progbits
        .globl thunk, table, global_ptr, patched, empty_slot, ptr_table, sysregs, spsel
# ldr x16, literal; br x16: an exception vector's trampoline.
thunk:  ldr     x16, 1f
        br      x16
1:      .quad   target
target: mov     x0, #42
        ret
# An offset table behind a bounds check.
table:  cmp     w0, #3
        b.hi    9f
        adr     x8, 5f
        adr     x9, .
        ldrsw   x10, [x8, w0, uxtw #2]
        add     x9, x9, x10
        br      x9
1:      mov     x0, #11
        ret
2:      mov     x0, #22
        ret
3:      mov     x0, #33
        ret
4:      mov     x0, #44
        ret
9:      mov     x0, #0
        ret
5:      .word   1b - (table + 12), 2b - (table + 12), 3b - (table + 12), 4b - (table + 12)
# A function pointer variable in the same segment: it can change, so its
# value now is followed but the jump keeps its default.
global_ptr:
        adrp    x8, var
        ldr     x8, [x8, :lo12:var]
        br      x8
# The function writes the slot itself.
patched:
        adr     x9, 1f
        str     x0, [x9]
        ldr     x16, 1f
        br      x16
1:      .quad   target
# Filled in by somebody else later.
empty_slot:
        ldr     x16, 1f
        br      x16
1:      .quad   0
# A table of pointers can change as well: its targets are followed, but the
# jump keeps its default.
ptr_table:
        and     x0, x0, #1
        adr     x8, 1f
        ldr     x8, [x8, x0, lsl #3]
        br      x8
1:      .quad   target, thunk
sysregs:
        mrs     x1, TPIDR_EL2
        msr     DAIFSet, #7
        msr     VBAR_EL2, x0
        tlbi    alle2
        at      s1e2r, x0
        mrs     x0, S3_4_C15_C0_1
        add     x0, x0, x1
        ret
# Another stack pointer: not modelled.
spsel:  msr     SPSel, #0
        ret
        .p2align 3
var:    .quad   target

# Bounds on another form of the index than the one the table is read with.
# Each table is followed by the next one's entries, which also lead to code.
        .section .fw, "awx", @progbits
        .globl masked, shifted
masked: cmp     w0, #2
        b.hi    9f
        and     x8, x0, #0xffffffff
        adr     x11, 5f
        adr     x9, .
        ldrsw   x10, [x11, x8, lsl #2]
        add     x9, x9, x10
        br      x9
1:      mov     x0, #1
        ret
2:      mov     x0, #2
        ret
3:      mov     x0, #3
        ret
9:      ret
shifted:
        sub     x10, x0, #128
        cmp     x10, #1
        b.hi    9b
        adr     x11, 6f
        adr     x12, .
        ldrsw   x13, [x11, x10, lsl #2]
        add     x12, x12, x13
        br      x12
4:      mov     x0, #4
        ret
7:      mov     x0, #5
        ret
5:      .word   1b - (masked + 16), 2b - (masked + 16), 3b - (masked + 16)
6:      .word   4b - (shifted + 16), 7b - (shifted + 16)
        .word   4b - (shifted + 12), 4b - (shifted + 8), 7b - (shifted + 8)

# Pointers behind a bounds check: every index has a known entry, but the
# entries themselves can change.
        .globl ptr_bounded
ptr_bounded:
        cmp     w0, #1
        b.hi    9f
        adr     x8, 1f
        ldr     x8, [x8, w0, uxtw #3]
        br      x8
9:      ret
        .p2align 3
1:      .quad   target, thunk
