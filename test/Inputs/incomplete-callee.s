# A callee whose lift is incomplete: it ends in a jump nobody can resolve.
.intel_syntax noprefix
.text
.globl helper
.type helper, @function
helper:
  mov rax, qword ptr [rdi]
  add rax, rsi
  push rax
  jmp rax
.size helper, . - helper

.globl outer
.type outer, @function
outer:
  sub rsp, 8
  call helper
  add rsp, 8
  ret
.size outer, . - outer
