# The same for 32-bit Windows (`call [slot]`).
.text
.globl _checked
.p2align 4
_checked:
  movl 4(%esp), %eax
  cmpl $7, (%eax)
  je 1f
  movl $1, 4(%eax)
  ret
1:
  pushl $3
  calll *__imp__ExitProcess@4
other:
  xorl %ebx, %ebx
  ret
