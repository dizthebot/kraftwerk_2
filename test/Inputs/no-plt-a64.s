# AArch64 with -fno-plt: `adrp; ldr; blr`, for the library's own exported
# functions and for imports.
.text
.globl leaf, middle, outer, joined, checked, twice
.type leaf,@function
.type middle,@function
.type outer,@function
.type joined,@function
.type checked,@function
.type twice,@function
leaf:
  adrp x8, sink
  str w0, [x8, :lo12:sink]
  str w1, [x8, :lo12:sink]
  ret
middle:
  stp x29, x30, [sp, #-16]!
  adrp x8, :got:leaf
  ldr x8, [x8, :got_lo12:leaf]
  blr x8
  adrp x8, sink
  str wzr, [x8, :lo12:sink]
  ldp x29, x30, [sp], #16
  ret
outer:
  stp x29, x30, [sp, #-16]!
  adrp x8, :got:middle
  ldr x8, [x8, :got_lo12:middle]
  blr x8
  adrp x8, sink
  str wzr, [x8, :lo12:sink]
  ldp x29, x30, [sp], #16
  ret
# One of two functions: neither load alone tells which.
joined:
  stp x29, x30, [sp, #-16]!
  adrp x8, :got:middle
  ldr x8, [x8, :got_lo12:middle]
  cbz x2, 1f
  adrp x8, :got:leaf
  ldr x8, [x8, :got_lo12:leaf]
1:
  blr x8
  ldp x29, x30, [sp], #16
  ret
# The cold block does not come back: what is behind it is another function.
checked:
  stp x29, x30, [sp, #-16]!
  ldr w8, [x0]
  cmp w8, #7
  b.eq 1f
  mov w9, #1
  str w9, [x0, #4]
  ldp x29, x30, [sp], #16
  ret
1:
  adrp x8, :got:__stack_chk_fail
  ldr x8, [x8, :got_lo12:__stack_chk_fail]
  blr x8
other:
  mov x19, xzr
  ldp x29, x30, [sp], #16
  ret
twice:
  stp x30, x19, [sp, #-16]!
  mov x19, x0
  adrp x8, :got:checked
  ldr x8, [x8, :got_lo12:checked]
  blr x8
  adrp x8, :got:checked
  mov x0, x19
  ldr x8, [x8, :got_lo12:checked]
  blr x8
  mov w0, wzr
  ldp x30, x19, [sp], #16
  ret
.local sink
.comm sink,4,4
