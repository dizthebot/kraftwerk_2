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
//   win_heap:   a handler writes a trampoline, then stores into a block
//               HeapAlloc returned, then jumps to the trampoline
//   win_tls:    a handler keeps the bytecode pointer in the block a TLS slot
//               holds (set before the stop at `ready`) across TlsGetValue
//   vm_rt:      native code calls a helper in another section (a protector's
//               runtime) after the virtual machine ran
.intel_syntax noprefix

.section .rodata
.balign 8
handlers:
  .quad h_x, h_y, h_add, h_exit, h_err, h_lock, h_tramp, h_go, h_heap, h_tls
code_err:   .byte 0, 1, 4, 2, 3
code_heap:  .byte 0, 1, 6, 8, 7, 2, 3
code_tls:   .byte 0, 1, 9, 2, 3
code_lock:  .byte 0, 1, 5, 2, 3
code_tramp: .byte 0, 1, 6, 7, 2, 3
code_plain: .byte 0, 1, 2, 3

.data
.balign 8
.globl __kraftwerk_iat
__kraftwerk_iat:
  // GetLastError, EnterCriticalSection, LeaveCriticalSection, ExitProcess,
  // GetProcessHeap, HeapAlloc, TlsAlloc, TlsSetValue, TlsGetValue
  .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
tls_index:
  .quad 0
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
  // A TLS slot that holds a heap block, as a runtime keeps its per-thread
  // data.
  call qword ptr [rip + __kraftwerk_iat + 48]
  mov qword ptr [rip + tls_index], rax
  call qword ptr [rip + __kraftwerk_iat + 32]
  mov rcx, rax
  xor edx, edx
  mov r8d, 64
  call qword ptr [rip + __kraftwerk_iat + 40]
  mov rcx, qword ptr [rip + tls_index]
  mov rdx, rax
  call qword ptr [rip + __kraftwerk_iat + 56]
  jmp ready

// Where the loader emulation stops for win_tls (its own section, at a fixed
// address).
.section .ready,"ax",@progbits
ready:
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
program win_heap, code_heap
program win_tls, code_tls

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

// A block from the heap, stored into: the trampoline h_tramp wrote stays
// known (and the frame, with the bytecode pointer on the stack).
h_heap:
  push r11
  sub rsp, 32
  call qword ptr [rip + __kraftwerk_iat + 32]
  mov rcx, rax
  xor edx, edx
  mov r8d, 64
  call qword ptr [rip + __kraftwerk_iat + 40]
  mov qword ptr [rax + 8], rax
  add rsp, 32
  pop r11
  jmp dispatch

// The bytecode pointer waits in the block the TLS slot holds.
h_tls:
  sub rsp, 40
  mov qword ptr [rsp + 32], r11
  mov rcx, qword ptr [rip + tls_index]
  call qword ptr [rip + __kraftwerk_iat + 64]
  mov r11, qword ptr [rsp + 32]
  mov qword ptr [rax], r11
  mov qword ptr [rsp + 32], rax
  mov rcx, qword ptr [rip + tls_index]
  call qword ptr [rip + __kraftwerk_iat + 64]
  mov r11, qword ptr [rax]
  add rsp, 40
  jmp dispatch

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

// (x + y) + 2, the + 2 by a helper in another section that calls another
// one (not a small leaf).
.globl vm_rt
.type vm_rt, @function
vm_rt:
  sub rsp, 40
  call enter_add
  mov rcx, rax
  call rt_twice
  add rsp, 40
  ret

.section .rt,"ax",@progbits
.globl rt_twice
.type rt_twice, @function
rt_twice:
  sub rsp, 40
  call rt_inc
  mov rcx, rax
  call rt_inc
  add rsp, 40
  ret
rt_inc:
  lea rax, [rcx + 1]
  ret
