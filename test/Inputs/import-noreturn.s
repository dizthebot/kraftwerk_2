# Windows x86-64: calls through import slots. `checked` ends in one that does
# not return, `killer` calls one that does (of another process).
.text
.globl checked, twice, killer
.p2align 4
checked:
  subq $40, %rsp
  cmpl $7, (%rcx)
  je 1f
  movl $1, 4(%rcx)
  addq $40, %rsp
  ret
1:
  movl $3, %ecx
  callq *__imp_ExitProcess(%rip)
other:
  xorl %ebx, %ebx
  addq $40, %rsp
  ret
.p2align 4
twice:
  pushq %rbx
  subq $32, %rsp
  movq %rcx, %rbx
  callq checked
  movq %rbx, %rcx
  callq checked
  addq $32, %rsp
  popq %rbx
  ret
.p2align 4
killer:
  pushq %rbx
  subq $32, %rsp
  movq %rdx, %rbx
  movl $1, %edx
  callq *__imp_TerminateProcess(%rip)
  movl $5, (%rbx)
  addq $32, %rsp
  popq %rbx
  ret
