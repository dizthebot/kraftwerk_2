# `ret imm16` with an operand of 0x8000 and more: zero-extended.
.intel_syntax noprefix
.text
.globl wide
.type wide, @function
wide:
  mov eax, edi
  ret 0x8955
.size wide, . - wide

.globl narrow
.type narrow, @function
narrow:
  mov eax, edi
  ret 0x7ff8
.size narrow, . - narrow

# As a jump.
.globl through
.type through, @function
through:
  mov rcx, rsp
  sub rsp, 0x10000
  lea rax, [rip + 1f]
  push rax
  ret 0x8008
1:
  mov rax, rcx
  sub rax, rsp
  mov rsp, rcx
  ret
.size through, . - through

.globl caller
.type caller, @function
caller:
  sub rsp, 8
  call through
  add rsp, 8
  inc rax
  ret
.size caller, . - caller
