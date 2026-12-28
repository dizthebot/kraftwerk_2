# Calls through pointers with registers that hold no argument.
  .intel_syntax noprefix
  .text
  .globl left_behind, partly_written, not_a_parameter, own_parameter, helper, _start
# rsi is 5 on one way, what `helper` left on the other.
left_behind:
  push rbx
  mov rbx, rdi
  mov esi, 5
  test rdi, rdi
  je 1f
  call helper
1: mov rdi, rbx
  call [rip + pointer]
  pop rbx
  ret
# dl is scratch: the rest of rdx is as it came in, and nobody passes it.
partly_written:
  cmp rsi, 4
  setbe dl
  mov byte ptr [rip + flag], dl
  push rax
  call [rip + pointer]
  pop rcx
  ret
# Nobody passes rsi, so rdx is no argument either.
not_a_parameter:
  mov edx, 7
  push rax
  call [rip + pointer]
  pop rcx
  ret
# The callers pass rsi: handed on, and rdx after it.
own_parameter:
  mov edx, 7
  push rax
  call [rip + pointer]
  pop rcx
  ret
helper:
  mov qword ptr [rip + flag], rdi
  mov esi, 9
  ret
_start:
  mov edi, 1
  call left_behind
  mov edi, 2
  call left_behind
  mov edi, 1
  mov esi, 2
  call partly_written
  mov edi, 1
  mov esi, 2
  call partly_written
  mov edi, 1
  call not_a_parameter
  mov edi, 2
  call not_a_parameter
  mov edi, 1
  mov esi, 2
  call own_parameter
  mov edi, 1
  mov esi, 2
  call own_parameter
  ret
  .bss
pointer: .quad 0
flag: .quad 0
