# A helper that sets callee-saved registers for its caller (instructions
# an obfuscator moved out of the function), and one that keeps them.
.intel_syntax noprefix
.text
.type set_rbx, @function
set_rbx:
  mov rbx, rdi
  ret
.size set_rbx, . - set_rbx

.type keeps, @function
keeps:
  push rbx
  mov rbx, rsi
  lea rax, [rbx + 7]
  pop rbx
  ret
.size keeps, . - keeps

.globl moved
.type moved, @function
moved:
  push rbx
  call set_rbx
  lea rax, [rbx + 1]
  pop rbx
  ret
.size moved, . - moved

.globl kept
.type kept, @function
kept:
  push rbx
  mov rbx, rdi
  call keeps
  lea rax, [rbx + rax]
  pop rbx
  ret
.size kept, . - kept
