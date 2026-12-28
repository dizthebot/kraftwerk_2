# What -fno-plt makes of calls: `call *slot(%rip)`, for the library's own
# exported functions and for imports.
.text
.globl leaf, middle, outer, checked, twice
.type leaf,@function
.type middle,@function
.type outer,@function
.type checked,@function
.type twice,@function
leaf:
  movl %edi, sink(%rip)
  movl %esi, sink2(%rip)
  ret
.p2align 4
middle:
  pushq %rax
  callq *leaf@GOTPCREL(%rip)
  movl $3, sink(%rip)
  popq %rax
  ret
.p2align 4
outer:
  pushq %rax
  callq *middle@GOTPCREL(%rip)
  movl $4, sink2(%rip)
  popq %rax
  ret
# The cold block does not come back: what is behind it is another function.
.p2align 4
checked:
  subq $8, %rsp
  cmpl $7, (%rdi)
  je 1f
  movl $1, 4(%rdi)
  addq $8, %rsp
  ret
1:
  callq *__stack_chk_fail@GOTPCREL(%rip)
other:
  xorl %ebx, %ebx
  addq $8, %rsp
  ret
.p2align 4
twice:
  pushq %rbx
  movq %rdi, %rbx
  callq *checked@GOTPCREL(%rip)
  movq %rbx, %rdi
  callq *checked@GOTPCREL(%rip)
  xorl %eax, %eax
  popq %rbx
  ret
.local sink, sink2
.comm sink,4,4
.comm sink2,4,4
