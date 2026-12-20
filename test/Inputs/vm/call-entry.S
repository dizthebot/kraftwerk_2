// A VM entered by a `call` that never returns, for vm-call-entry.test: the
// return address is where the bytecode lies, handlers reach the dispatcher
// through calls whose return address they drop, and the last `ret` goes to
// the caller of the whole function, three calls up.
.intel_syntax noprefix
.section .rodata
.p2align 3
handlers:
  .quad h_x            // 0: push x
  .quad h_y            // 1: push y
  .quad h_add          // 2: add
  .quad h_xor          // 3: xor with the next byte
  .quad h_exit         // 4: result on top; leave
  .quad h_loop         // 5: if (--x) go back by the next byte

.text
// vm_mix(x, y) = (x + y) ^ 0x55
.globl vm_mix
.type vm_mix, @function
vm_mix:
  push 0x1234
  call vm_enter
  .byte 0 ^ 0x5a, 1 ^ 0x5a, 2 ^ 0x5a, 3 ^ 0x5a, 0x55, 4 ^ 0x5a
  .byte 0x06, 0x0f, 0x0b       // never run, no code

// vm_twice(x, y) = (x + x + y) ^ 0x33, entered one call deeper.
.globl vm_twice
.type vm_twice, @function
vm_twice:
  push 0x1234
  call 1f
  .byte 0x06
1:
  add rsp, 8
  call vm_enter
  .byte 0 ^ 0x5a, 0 ^ 0x5a, 2 ^ 0x5a, 1 ^ 0x5a, 2 ^ 0x5a, 3 ^ 0x5a, 0x33
  .byte 4 ^ 0x5a, 0x06

// vm_loop(x, y): a virtual loop that runs x times.
.globl vm_loop
.type vm_loop, @function
vm_loop:
  push 0x1234
  call vm_enter
  .byte 1 ^ 0x5a, 1 ^ 0x5a, 2 ^ 0x5a, 5 ^ 0x5a, 4, 4 ^ 0x5a, 0x06

// [rsp] = bytecode, [rsp + 8] = the pushed constant, [rsp + 16] = the
// address to return to.
vm_enter:
  mov r10, qword ptr [rsp]
  mov r11, rsp
  mov r8, rdi
  mov r9, rsi
  rdtsc                        // junk: the result is dropped
  jmp dispatch

dispatch:
  movzx eax, byte ptr [r10]
  xor al, 0x5a
  inc r10
  lea rdx, [rip + handlers]
  jmp qword ptr [rdx + 8 * rax]

// Called by handlers, but goes on with the next instruction.
next_op:
  lea rsp, [rsp + 8]
  jmp dispatch

h_x:
  push r8
  call next_op
  .byte 0x06
h_y:
  push r9
  call next_op
  .byte 0x06
h_add:
  pop rcx
  add qword ptr [rsp], rcx
  call next_op
  .byte 0x06
h_xor:
  movzx ecx, byte ptr [r10]
  inc r10
  xor qword ptr [rsp], rcx
  call next_op
  .byte 0x06
h_loop:
  movzx ecx, byte ptr [r10]
  inc r10
  mov rax, r10
  sub rax, rcx
  dec r8
  cmovne r10, rax
  call next_op
  .byte 0x06
h_exit:
  pop rax
  lea rsp, [r11 + 16]
  ret

// Calls that do return, around a VM.
.globl around
.type around, @function
around:
  call vm_mix
  mov rdi, rax
  call plus3
  ret
plus3:
  lea rax, [rdi + 3]
  ret
