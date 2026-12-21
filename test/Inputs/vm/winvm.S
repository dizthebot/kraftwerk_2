// A virtual machine in a Windows program (made a PE by make-pe-from-elf.py,
// imports through __kraftwerk_iat): its context is a global that holds an
// address in the frame, so calls that may write memory lose the frame.
//   win_err:    a handler calls GetLastError (writes no memory of the program)
//   win_lock:   a handler keeps the bytecode pointer next to a critical
//               section across EnterCriticalSection / LeaveCriticalSection
//   win_tramp:  a handler writes a trampoline into zeroed code, another one
//               jumps there
//   vm_twice:   native code entering the virtual machine twice through a
//               helper, with a small helper called in between
.intel_syntax noprefix

.section .rodata
.balign 8
handlers:
  .quad h_x, h_y, h_add, h_exit, h_err, h_lock, h_tramp, h_go
code_err:   .byte 0, 1, 4, 2, 3
code_lock:  .byte 0, 1, 5, 2, 3
code_tramp: .byte 0, 1, 6, 7, 2, 3
code_plain: .byte 0, 1, 2, 3

.data
.balign 8
.globl __kraftwerk_iat
__kraftwerk_iat:
  // GetLastError, EnterCriticalSection, LeaveCriticalSection, ExitProcess
  .quad 0, 0, 0, 0, 0
.balign 16
lock:
  .zero 40            // a CRITICAL_SECTION
lock_vip:
  .quad 0             // what follows it (an allocator's fields, say)

.bss
.balign 16
context:
  .zero 64
.set c_sp, 0          // rsp at entry
.set c_vsp, 8         // the virtual stack pointer, an address in the frame
.set c_x, 16
.set c_y, 24
.set c_tramp, 32      // where h_tramp goes on

// Code written at run time: zeros in the file.
.section .tramp,"awx",@progbits
.balign 16
tramp:
  .zero 64

.section .entry,"ax",@progbits
.globl start
.type start, @function
start:
  sub rsp, 40
  xor ecx, ecx
  call qword ptr [rip + __kraftwerk_iat + 24]
  int3

.text
.macro program name, code
.globl \name
.type \name, @function
\name:
  lea r10, [rip + context]
  mov qword ptr [r10 + c_sp], rsp
  mov qword ptr [r10 + c_x], rcx
  mov qword ptr [r10 + c_y], rdx
  sub rsp, 128
  lea rax, [rsp + 128]
  mov qword ptr [r10 + c_vsp], rax
  lea r11, [rip + \code]
  jmp dispatch
.endm
program win_err, code_err
program win_lock, code_lock
program win_tramp, code_tramp
program enter_add, code_plain

dispatch:
  movzx eax, byte ptr [r11]
  inc r11
  lea r9, [rip + handlers]
  jmp qword ptr [r9 + rax*8]

.macro push_reg slot
  lea r10, [rip + context]
  mov rax, qword ptr [r10 + c_vsp]
  sub rax, 8
  mov rcx, qword ptr [r10 + \slot]
  mov qword ptr [rax], rcx
  mov qword ptr [r10 + c_vsp], rax
  jmp dispatch
.endm
h_x:
  push_reg c_x
h_y:
  push_reg c_y

h_add:
  lea r10, [rip + context]
  mov rax, qword ptr [r10 + c_vsp]
  mov rcx, qword ptr [rax]
  add qword ptr [rax + 8], rcx
  add rax, 8
  mov qword ptr [r10 + c_vsp], rax
  jmp dispatch

h_exit:
  lea r10, [rip + context]
  mov rax, qword ptr [r10 + c_vsp]
  mov rax, qword ptr [rax]
  mov rsp, qword ptr [r10 + c_sp]
  ret

// The bytecode pointer waits on the stack: the call is volatile for r11.
h_err:
  push r11
  sub rsp, 32
  call qword ptr [rip + __kraftwerk_iat]
  add rsp, 32
  pop r11
  jmp dispatch

// ... or in the fields after the critical section.
h_lock:
  mov qword ptr [rip + lock_vip], r11
  sub rsp, 40
  lea rcx, [rip + lock]
  call qword ptr [rip + __kraftwerk_iat + 8]
  lea rcx, [rip + lock]
  call qword ptr [rip + __kraftwerk_iat + 16]
  add rsp, 40
  mov r11, qword ptr [rip + lock_vip]
  jmp dispatch

// Writes `mov rax, dispatch; jmp rax`, which h_go jumps to through the
// context (a constant jump target in the same handler would be followed into
// the zeros when the handler is lifted).
h_tramp:
  lea rax, [rip + tramp]
  mov word ptr [rax], 0xb848
  lea rcx, [rip + dispatch]
  mov qword ptr [rax + 2], rcx
  mov word ptr [rax + 10], 0xe0ff
  lea r10, [rip + context]
  mov qword ptr [r10 + c_tramp], rax
  jmp dispatch

h_go:
  lea r10, [rip + context]
  jmp qword ptr [r10 + c_tramp]

.globl peek
.type peek, @function
peek:
  mov rax, qword ptr [rcx]
  ret

// (x + y) + y, through the virtual machine twice.
.globl vm_twice
.type vm_twice, @function
vm_twice:
  push rbp
  mov rbp, rsp
  sub rsp, 48
  mov qword ptr [rbp - 8], rdx
  call enter_add
  mov qword ptr [rbp - 16], rax
  lea rcx, [rbp - 8]
  call peek
  mov rdx, rax
  mov rcx, qword ptr [rbp - 16]
  call enter_add
  leave
  ret
