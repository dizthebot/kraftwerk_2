  .intel_syntax noprefix
  .text
  .globl gadgettail, _start
# Two sites reach a shared gadget that tail-jumps through a global pointer.
# Each site pushes a distinct continuation, so at the gadget the stack
# pointer is a block argument merged from two different push sequences --
# both equal to the entry value, but offsetFrom cannot see through the phi.
# Recognising the gadget as a tail call (not an unresolved jump) depends on
# naming that merged address; otherwise every argument register is assumed.
gadgettail:
  test edi, edi
  je 1f
  lea rax, [rip + .Lk1]
  push rax
  jmp .Lgadget
.Lk1:
  ret
1:
  lea rax, [rip + .Lk2]
  push rax
  jmp .Lgadget
.Lk2:
  ret
.Lgadget:
  add rsp, 8
  jmp qword ptr [rip + fnptr]
_start:
  mov edi, 1
  call gadgettail
  ret
  .data
fnptr: .quad 0
