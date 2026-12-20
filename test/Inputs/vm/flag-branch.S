// A threaded VM for vm-flag-branch.test. Its conditional branch merges the
// flags of two operations, `(fa & 0x815) + ~(~fb | 0x815)`, and adds the
// displacement masked by one bit of them; another handler moves the bytecode
// pointer by bits of the stack pointer that cancel out.
.intel_syntax noprefix
.section .rodata
.p2align 3
handlers:
  .quad h_x            // 0: push x
  .quad h_y            // 1: push y
  .quad h_add          // 2: add
  .quad h_jz           // 3: pop; if it is 0 skip as many bytes as the next says
  .quad h_junk         // 4: nothing, with bits of the stack pointer
  .quad h_alias        // 5: top of the stack = y, through a rebuilt pointer
  .quad h_leak         // 6: half of the stack pointer into a global
  .quad h_exit         // 7: result on top; leave

code_either: .byte 0, 3, 2, 0, 7, 1, 7        // x ? x : y
code_junk:   .byte 0, 4, 1, 4, 2, 4, 7        // x + y
code_alias:  .byte 0, 5, 7
code_leak:   .byte 0, 6, 7

.bss
global: .zero 8

.text
.macro program name, code
.globl \name
.type \name, @function
\name:
  mov r11, rsp
  mov r8, rdi
  mov r9, rsi
  lea r10, [rip + \code]
  jmp dispatch
.endm
program vm_either, code_either
program vm_junk, code_junk
program vm_alias, code_alias
program vm_leak, code_leak

dispatch:
  movzx eax, byte ptr [r10]
  inc r10
  lea rdx, [rip + handlers]
  jmp qword ptr [rdx + 8 * rax]

h_x:
  push r8
  jmp dispatch
h_y:
  push r9
  jmp dispatch
h_add:
  pop rcx
  add qword ptr [rsp], rcx
  jmp dispatch
h_jz:
  pop rax
  movzx ecx, byte ptr [r10]
  inc r10
  cmp rax, 1
  pushfq
  pop rsi
  test rax, rax
  pushfq
  pop rdx
  not rdx
  or rdx, 0x815
  not rdx
  and rsi, 0x815
  add rdx, rsi
  and rdx, 0x40
  shr rdx, 6
  neg rdx
  and rcx, rdx
  add r10, rcx
  jmp dispatch
h_junk:
  push rsp                     // half of a stack address read back
  mov cx, word ptr [rsp]
  add rsp, 8
  mov dx, cx
  not dx
  and dx, cx
  movzx edx, dx
  add r10, rdx
  mov rax, rsp                 // a partial write over a stack address
  mov al, 0x12
  push rax
  mov cx, word ptr [rsp]
  add rsp, 8
  mov dx, cx
  not dx
  and dx, cx
  movzx edx, dx
  add r10, rdx
  jmp dispatch
h_alias:
  push rsp
  mov ecx, dword ptr [rsp]
  mov edx, dword ptr [rsp + 4]
  add rsp, 8
  shl rdx, 32
  or rdx, rcx
  mov qword ptr [rdx], r9
  jmp dispatch
h_leak:
  push rsp
  mov ecx, dword ptr [rsp]
  add rsp, 8
  mov dword ptr [rip + global], ecx
  jmp dispatch
h_exit:
  pop rax
  mov rsp, r11
  ret
