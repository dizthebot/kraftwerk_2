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
//   win_same:   a handler goes on only if GetCurrentThreadId returns the same
//               twice (it always does)
//   win_owner:  a handler goes on only on the thread that ran `start`
//   win_back:   a handler calls GetLastError so that it returns into code the
//               handler wrote
//   win_side:   a branch on input data, one side of which goes through code
//               an earlier handler wrote before both meet
//   win_web, win_webj: a handler with six branches on input data, one behind
//               the other, whose ways all meet at one block, or through jumps
//               at one address; each adds another number to y
//   win_alias:  a handler writes a stack slot three times; what it wrote second
//               is read before the third, by another pointer
//   win_rsp:    a handler adds up flags of arithmetic with rsp: those that are
//               the same wherever a stack is, and its parity and sign
//   vm_rt:      native code calls a helper in another section (a protector's
//               runtime) after the virtual machine ran
//   pi_sum:     a machine entered for each virtual instruction (`push op;
//               push next; jmp [pi_entry]` each), its operand stack the native
//               stack, left through an import: a virtual loop
//   pi_deep:    the same machine in a loop whose body goes eleven values deep
//               on its operand stack
//   pi_le:      the same machine with a branch by two conditions, which each
//               way uses again for the address of a stack slot, outside
//   pi_sel:     the same machine; where a loop goes on is `c ? a : !c * b`,
//               and a jump comes before it is used
//   pi_finds:   the same machine; a search in a list on two ways, by the same
//               code with a jump for each entry
//   pi_walks:   the same machine; goes through a list whose nodes are 64 KB
//               apart, by an address it keeps in memory, and runs the code each
//               names
//   pi_fill:    the same machine; a loop stores into an array above the return
//               address, with the way out of the handler on the stack below
//   pi_drain:   the same from the array's end, after another loop: the index
//               counts down
//   pi_took:    after the same machine, a branch one side of which reads one of
//               two numbers by the condition and then calls an import
//   pi_many:    the same machine with twenty virtual branches in a row, whose
//               ways join again
//   fa_loop:    a machine whose entry code is told by the function's address
//               which one runs; after a loop its code enters that of another
//               function, fa_leaf, by the same way
.intel_syntax noprefix

.section .rodata
.balign 8
handlers:
  .quad h_x, h_y, h_add, h_exit, h_err, h_lock, h_tramp, h_go, h_heap, h_tls
  .quad h_same, h_owner, h_back, h_side, h_web, h_webj, h_alias, h_rsp
code_err:   .byte 0, 1, 4, 2, 3
code_heap:  .byte 0, 1, 6, 8, 7, 2, 3
code_tls:   .byte 0, 1, 9, 2, 3
code_same:  .byte 0, 1, 10, 2, 3
code_owner: .byte 0, 1, 11, 2, 3
code_back:  .byte 0, 1, 12, 2, 3
code_side:  .byte 0, 1, 6, 13, 2, 3
code_web:   .byte 14, 0, 1, 2, 3
code_webj:  .byte 15, 0, 1, 2, 3
code_alias: .byte 16, 0, 1, 2, 3
code_rsp:   .byte 17, 0, 1, 2, 3
code_lock:  .byte 0, 1, 5, 2, 3
code_tramp: .byte 0, 1, 6, 7, 2, 3
code_plain: .byte 0, 1, 2, 3
fa_code:
  .byte 0
.balign 8
fa_handlers:
  .quad fa_first
pi_handlers:
  .quad pi_y, pi_add, pi_dec, pi_jnz, pi_jnzb, pi_jle, pi_jsel, pi_find, pi_walk
  .quad pi_put, pi_jne, pi_putd
pi_targets:
  .quad pi_loop, pi_deep_loop
.altmacro
.macro pi_step n
  .quad pi_many_\n
.endm
.set i, 0
.rept 20
  pi_step %i
  .set i, i + 1
.endr
.noaltmacro
  .quad pi_le_low     // 22
  .quad pi_sel_loop, pi_find_loop, pi_walk_loop
  .quad pi_fill_loop, pi_drain_wait, pi_drain_loop // 26
pi_bytes:             // each branch of pi_many reads its own
  .byte 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21

.data
.balign 8
.globl __kraftwerk_iat
__kraftwerk_iat:
  // GetLastError, EnterCriticalSection, LeaveCriticalSection, ExitProcess,
  // GetProcessHeap, HeapAlloc, TlsAlloc, TlsSetValue, TlsGetValue,
  // GetCurrentThreadId
  .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
tls_index:
  .quad 0
owner:                // the id of the thread that ran `start`
  .quad 0
.balign 16
lock:
  .zero 40            // a CRITICAL_SECTION
lock_vip:
  .quad 0             // what follows it (an allocator's fields, say)
pi_table:             // in writable data: not a jump table to the lifter
  .quad pi_handlers
pi_entry:             // the entry code's parts, jumped to through these (as
  .quad pi_enter      // through trampolines a runtime wrote)
pi_entry2:
  .quad pi_fetch
pi_way_out:
  .quad pi_leave
pi_search:
  .quad pi_find_step
pi_keys:              // a list pi_find goes through
  .long 3, 1, 4, 15, 92, 65, 35, 89, 79, 32, 38, 46
  .long 26, 43, 383, 27, 950, 288, 419, 71, 69, 39, 93, 7
web_end:
  .quad h_web_end
pi_walk_next:
  .quad pi_walk_step
pi_at:
  .quad 0
.balign 16
pi_nodes:             // the next one, code, in two pieces 64 KB apart
  .quad pi_nodes + 16, pi_walk_a
  .quad pi_nodes + 0x10000, pi_walk_b
  .zero 0x10000 - 32
  .quad pi_nodes + 0x10010, pi_walk_b
  .quad 0, pi_walk_a
took_numbers:         // for x >= y (not read), x < y
  .quad 5, 7
side_tramp:
  .quad tramp
side_dispatch:
  .quad dispatch
fa_entry:
  .quad fa_enter
fa_vip:
  .quad fa_code
fa_table:
  .quad fa_handlers
fa_again:
  .quad fa_body

.bss
.balign 16
context:
  .zero 64
.set c_sp, 0          // rsp at entry
.set c_vsp, 8         // the virtual stack pointer, an address in the frame
.set c_x, 16
.set c_y, 24
.set c_tramp, 32      // where h_tramp goes on
// The machine entered for each instruction: the instruction and where it goes
// on, written by each (the same bytes read for each).
pi_code:
  .quad 0
pi_next:
  .quad 0
pi_low:               // 0 if rbx <= 28, else far off; rbx < 28;
  .quad 0, 0, 0       // rbx <= 28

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
  call qword ptr [rip + __kraftwerk_iat + 72]
  mov dword ptr [rip + owner], eax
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
program win_same, code_same
program win_owner, code_owner
program win_back, code_back
program win_side, code_side
program win_web, code_web
program win_webj, code_webj
program win_alias, code_alias
program win_rsp, code_rsp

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

// Another thread would go on at an address nothing is known of.
h_same:
  sub rsp, 56
  mov qword ptr [rsp + 40], r11
  call qword ptr [rip + __kraftwerk_iat + 72]
  mov dword ptr [rsp + 48], eax
  call qword ptr [rip + __kraftwerk_iat + 72]
  cmp eax, dword ptr [rsp + 48]
  jne h_other
  mov r11, qword ptr [rsp + 40]
  add rsp, 56
  jmp dispatch
h_owner:
  sub rsp, 56
  mov qword ptr [rsp + 40], r11
  call qword ptr [rip + __kraftwerk_iat + 72]
  cmp eax, dword ptr [rip + owner]
  jne h_other
  mov r11, qword ptr [rsp + 40]
  add rsp, 56
  jmp dispatch
h_other:
  lea r10, [rip + context]
  jmp qword ptr [r10 + c_x]

// Writes `movabs r10, h_back2; jmp r10`, where the import returns; its address is in c_tramp
// then (not a constant to the lifter, which knows the zeros there).
h_back:
  lea rcx, [rip + tramp + 16]
  mov word ptr [rcx], 0xba49
  lea rax, [rip + h_back2]
  mov qword ptr [rcx + 2], rax
  mov word ptr [rcx + 10], 0xff41
  mov byte ptr [rcx + 12], 0xe2
  lea r10, [rip + context]
  mov qword ptr [r10 + c_tramp], rcx
  sub rsp, 56
  mov qword ptr [rsp + 40], r11
  push qword ptr [r10 + c_tramp]
  jmp qword ptr [rip + __kraftwerk_iat]
h_back2:
  mov r11, qword ptr [rsp + 40]
  add rsp, 56
  jmp dispatch
// (After h_tramp.) Both sides go to `dispatch`, one through the trampoline.
h_side:
  lea r10, [rip + context]
  mov rax, qword ptr [r10 + c_x]
  cmp rax, qword ptr [r10 + c_y]
  jb 1f
  jmp qword ptr [rip + side_tramp]
1:
  jmp qword ptr [rip + side_dispatch]

// y = x + 1
h_alias:
  lea r10, [rip + context]
  mov r9, qword ptr [r10 + c_vsp] // rsp + 128
  mov rcx, qword ptr [r10 + c_x]
  mov qword ptr [rsp + 120], r11
  mov qword ptr [rsp + 120], rcx
  mov rdx, qword ptr [r9 - 8]
  mov qword ptr [rsp + 120], r10
  inc rdx
  mov qword ptr [r10 + c_y], rdx
  jmp dispatch

// y = 0x45000 + (parity of rsp - 24 ? 2 : 0) + (its sign ? 1 : 0)
.macro flag_bit set, bit
  \set cl
  lea rdx, [rdx + rcx*\bit]
.endm
h_rsp:
  lea r10, [rip + context]
  xor edx, edx
  xor ecx, ecx
  sub rsp, 24
  flag_bit setc, 1     // 0
  add rsp, 24
  sub rsp, 24
  flag_bit seto, 2     // 0
  add rsp, 24
  flag_bit setnz, 4    // 1
  sub rsp, 24
  add rsp, 24
  flag_bit setc, 8     // 0
  shl rdx, 4
  sub rsp, -16
  flag_bit setc, 4     // 1
  sub rsp, 16
  flag_bit setz, 1     // 0
  cmp rsp, 32
  flag_bit setb, 8     // 0
  shl rdx, 2
  cmp rsp, 32
  flag_bit seta, 4     // 1
  shl rdx, 9
  sub rsp, 24
  flag_bit setp, 1
  add rsp, 24
  shl rdx, 1
  sub rsp, 24
  flag_bit sets, 1
  add rsp, 24
  mov qword ptr [r10 + c_y], rdx
  jmp dispatch

// Adds to y the number of the lowest set bit of x among six, else 7.
.macro web_ways name, to:vararg
\name:
  lea r10, [rip + context]
  mov rax, qword ptr [r10 + c_x]
  test al, 1
  jnz 1f
  test al, 2
  jnz 2f
  test al, 4
  jnz 3f
  test al, 8
  jnz 4f
  test al, 16
  jnz 5f
  test al, 32
  jnz 6f
  mov ecx, 7
  jmp \to
1:
  mov ecx, 1
  jmp \to
2:
  mov ecx, 2
  jmp \to
3:
  mov ecx, 3
  jmp \to
4:
  mov ecx, 4
  jmp \to
5:
  mov ecx, 5
  jmp \to
6:
  mov ecx, 6
  jmp \to
.endm
web_ways h_web, h_web_end
web_ways h_webj, qword ptr [rip + web_end]
h_web_end:
  add qword ptr [r10 + c_y], rcx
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

// 3 * x * y + 1 for x >= 1: a loop for the product, then fa_leaf's code.
.text
.globl fa_loop
.type fa_loop, @function
fa_loop:
  lea r10, [rip + fa_loop]
  jmp qword ptr [rip + fa_entry]
.globl fa_leaf
.type fa_leaf, @function
fa_leaf:
  lea r10, [rip + fa_leaf]
  jmp qword ptr [rip + fa_entry]
fa_enter:             // the same for each function, up to r10
  mov r11, qword ptr [rip + fa_vip]
  movzx eax, byte ptr [r11]
  mov r9, qword ptr [rip + fa_table]
  jmp qword ptr [r9 + rax*8]
fa_first:
  lea rax, [rip + fa_leaf]
  cmp r10, rax
  je fa_leaf_body
  xor r8d, r8d
fa_body:
  add r8, rdx
  dec rcx
  jz fa_call
  jmp qword ptr [rip + fa_again]
fa_call:
  lea rax, [rip + fa_back]
  push rax
  mov rcx, r8
  lea r10, [rip + fa_leaf]
  jmp qword ptr [rip + fa_entry]
fa_leaf_body:
  lea rax, [rcx + rcx*2]
  ret
fa_back:
  inc rax
  ret
.section .rt,"ax",@progbits

// The machine entered for each virtual instruction. rbx and rsi are its
// registers (kept across the import it leaves through), the native stack is
// its operand stack.
.equ PI_Y, 0          // push rsi
.equ PI_ADD, 1
.equ PI_DEC, 2        // rbx -= 1
.equ PI_JNZ, 3        // if rbx != 0, go on at pi_targets[the next byte]
.equ PI_JLE, 5        // if rbx <= 28 (unsigned), go on at pi_targets[...]
.equ PI_JSEL, 6       // PI_JNZ without a branch; one more jump to the way out
.equ PI_FIND, 7       // rsi += the place of 7 in pi_keys
.equ PI_WALK, 8       // rsi = 3 * rsi or rsi + 5, for each of pi_nodes
.equ PI_PUT, 9        // rbp[rbx++] = sil; rsi += 3, its way out on the stack
.equ PI_JNE, 10       // if rbx != rdi, go on at pi_targets[...]
.equ PI_PUTD, 11      // rbp[rbx-- - 1] = sil; rsi += 3
.equ PI_JNZB, 4       // the same with the byte at pi_bytes[the next byte]
.macro pi op, arg=0
  push \op + (\arg << 8)
  lea rax, [rip + 1f]
  push rax
  jmp qword ptr [rip + pi_entry]
1:
.endm

.text
// r = 0; do r += y; while (--x);   x * y for x >= 1
.globl pi_sum
.type pi_sum, @function
pi_sum:
  push rbx
  push rsi
  sub rsp, 8
  mov rbx, rcx
  mov rsi, rdx
  push 0
pi_loop:
  pi PI_Y
  pi PI_ADD
  pi PI_DEC
  pi PI_JNZ, 0
  pop rax
  add rsp, 8
  pop rsi
  pop rbx
  ret

// r = 0; do r += 10 * y; while (--x);   10 * x * y for x >= 1, the 10 * y
// by ten pushes and ten additions.
.globl pi_deep
.type pi_deep, @function
pi_deep:
  push rbx
  push rsi
  sub rsp, 8
  mov rbx, rcx
  mov rsi, rdx
  push 0
pi_deep_loop:
  .rept 10
  pi PI_Y
  .endr
  .rept 10
  pi PI_ADD
  .endr
  pi PI_DEC
  pi PI_JNZ, 1
  pop rax
  add rsp, 8
  pop rsi
  pop rbx
  ret

// n = (x & 31) + 1;  for (i = 0; i != n; i++) a[i] = y + 3 * i;   a[n - 1]
// The array is in the caller's part of the frame.
.macro pi_array
  push rbp
  push rbx
  push rsi
  push rdi
  lea rbp, [rsp + 40]
  mov rsi, rdx
  mov edi, ecx
  and edi, 31
  inc edi
.endm
.macro pi_array_end
  movzx eax, byte ptr [rbp + rdi - 1]
  pop rdi
  pop rsi
  pop rbx
  pop rbp
  ret
.endm
.globl pi_fill
.type pi_fill, @function
pi_fill:
  pi_array
  xor ebx, ebx
pi_fill_loop:
  pi PI_PUT
  pi PI_JNE, 26
  pi_array_end

// The same from the end, all 32: for (i = 32; i--;) a[i] = y + 3 * (31 - i);
// A loop of n rounds before it, so that not everything is unrolled.
.globl pi_drain
.type pi_drain, @function
pi_drain:
  pi_array
  mov rbx, rdi
pi_drain_wait:
  pi PI_DEC
  pi PI_JNZ, 27
  mov ebx, 32
pi_drain_loop:
  pi PI_PUTD
  pi PI_JNZ, 28
  pi_array_end

// x <= 28 (unsigned) ? 3 * y + 1 : y
.globl pi_le
.type pi_le, @function
pi_le:
  push rbx
  push rsi
  sub rsp, 8
  mov rbx, rcx
  mov rsi, rdx
  push 0
  pi PI_JLE, 22
  mov rax, qword ptr [rip + pi_low + 8] // on the other way far off
  mov rdx, 0x123456789a
  imul rax, rdx
  mov qword ptr [rsp + rax], rsi
  pop rax
  add rsp, 8
  pop rsi
  pop rbx
  ret
pi_le_low:
  mov rax, qword ptr [rip + pi_low]
  lea rcx, [rsi + 2*rsi]
  mov qword ptr [rsp + rax], rcx
  mov rax, qword ptr [rip + pi_low + 16]
  dec rax
  mov rdx, 0x123456789a
  imul rax, rdx
  add qword ptr [rsp + rax], 1
  pop rax
  add rsp, 8
  pop rsi
  pop rbx
  ret

// x * y for x >= 1
.globl pi_sel
.type pi_sel, @function
pi_sel:
  push rbx
  push rsi
  sub rsp, 8
  mov rbx, rcx
  mov rsi, rdx
  push 0
pi_sel_loop:
  pi PI_Y
  pi PI_ADD
  pi PI_DEC
  pi PI_JSEL, 23
  pop rax
  add rsp, 8
  pop rsi
  pop rbx
  ret

// do y = (y & 1 ? 3 * (y + 23) : y + 23 + 5); while (--x);
.globl pi_finds
.type pi_finds, @function
pi_finds:
  push rbx
  push rsi
  sub rsp, 8
  mov rbx, rcx
  mov rsi, rdx
pi_find_loop:
  test sil, 1
  jz 8f
  pi PI_FIND
  lea rsi, [rsi + 2*rsi]
  jmp 9f
8:
  pi PI_FIND
  add rsi, 5
9:
  pi PI_DEC
  pi PI_JNZ, 24
  mov rax, rsi
  add rsp, 8
  pop rsi
  pop rbx
  ret

// do y = 9 * y + 30; while (--x);
.globl pi_walks
.type pi_walks, @function
pi_walks:
  push rbx
  push rsi
  sub rsp, 8
  mov rbx, rcx
  mov rsi, rdx
pi_walk_loop:
  pi PI_WALK
  pi PI_DEC
  pi PI_JNZ, 25
  mov rax, rsi
  add rsp, 8
  pop rsi
  pop rbx
  ret

// x - 1 < y (unsigned) ? y + 7 : y
.globl pi_took
.type pi_took, @function
pi_took:
  push rbx
  push rsi
  sub rsp, 40
  mov rbx, rcx
  mov rsi, rdx
  pi PI_DEC
  xor ecx, ecx
  cmp rbx, rsi
  setb cl
  jb 2f
1:
  mov rax, rsi
  add rsp, 40
  pop rsi
  pop rbx
  ret
2:
  lea r9, [rip + took_numbers]
  add rsi, qword ptr [r9 + rcx*8]
  call qword ptr [rip + __kraftwerk_iat]
  jmp 1b

// Twenty times: x -= x ? 1 : 2;   the ways of each branch join again.
.altmacro
.macro pi_many_step n
  pi PI_JNZB, \n
  pi PI_DEC
pi_many_\n:
  pi PI_DEC
.endm
.globl pi_many
.type pi_many, @function
pi_many:
  push rbx
  push rsi
  sub rsp, 8
  mov rbx, rcx
  .set i, 0
  .rept 20
  pi_many_step %i
  .set i, i + 1
  .endr
  mov rax, rbx
  add rsp, 8
  pop rsi
  pop rbx
  ret
.noaltmacro

pi_enter:
  pop qword ptr [rip + pi_next]
  pop qword ptr [rip + pi_code]
  // As a runtime saves the last error: the fetch stays a load.
  call qword ptr [rip + __kraftwerk_iat]
  jmp qword ptr [rip + pi_entry2]
pi_fetch:
  movzx eax, byte ptr [rip + pi_code]
  mov r9, qword ptr [rip + pi_table]
  jmp qword ptr [r9 + rax*8]
pi_y:
  push rsi
  jmp pi_leave
pi_add:
  pop rax
  add qword ptr [rsp], rax
  jmp pi_leave
pi_dec:
  dec rbx
  jmp pi_leave
pi_jnz:
  test rbx, rbx
  jz pi_leave
  movzx eax, byte ptr [rip + pi_code + 1]
  lea r9, [rip + pi_targets]
  mov rax, qword ptr [r9 + rax*8]
  mov qword ptr [rip + pi_next], rax
  jmp pi_leave
pi_put:
  push qword ptr [rip + pi_next]
  mov byte ptr [rbp + rbx], sil
  add rsi, 3
  inc rbx
  jmp qword ptr [rip + __kraftwerk_iat]
pi_putd:
  push qword ptr [rip + pi_next]
  mov byte ptr [rbp + rbx - 1], sil
  dec rbx
  add rsi, 3
  jmp qword ptr [rip + __kraftwerk_iat]
pi_jne:
  cmp rbx, rdi
  je pi_leave
  movzx eax, byte ptr [rip + pi_code + 1]
  lea r9, [rip + pi_targets]
  mov rax, qword ptr [r9 + rax*8]
  mov qword ptr [rip + pi_next], rax
  jmp pi_leave
pi_jle:
  xor eax, eax
  xor edx, edx
  cmp rbx, 28
  setb al
  sete dl
  mov qword ptr [rip + pi_low + 8], rax
  or rax, rdx
  mov qword ptr [rip + pi_low + 16], rax
  xor ecx, ecx         // a choice by each of the two
  mov rax, 0x123456789a
  cmp rbx, 28
  cmovb rax, rcx
  cmove rax, rcx
  mov qword ptr [rip + pi_low], rax
  xor eax, eax         // once more
  xor edx, edx
  cmp rbx, 28
  setb al
  sete dl
  or rdx, rax
  movzx eax, byte ptr [rip + pi_code + 1]
  lea r9, [rip + pi_targets]
  mov rax, qword ptr [r9 + rax*8]
  test rdx, rdx
  cmovz rax, qword ptr [rip + pi_next]
  mov qword ptr [rip + pi_next], rax
  jmp pi_leave
pi_jsel:
  movzx eax, byte ptr [rip + pi_code + 1]
  lea r9, [rip + pi_targets]
  mov rax, qword ptr [r9 + rax*8]
  xor ecx, ecx
  test rbx, rbx
  sete cl
  imul rcx, qword ptr [rip + pi_next]
  test rbx, rbx
  cmovnz rcx, rax
  mov qword ptr [rip + pi_next], rcx
  jmp qword ptr [rip + pi_way_out]
pi_find:
  xor r10d, r10d
  jmp qword ptr [rip + pi_search]
pi_find_step:
  lea r9, [rip + pi_keys]
  mov eax, dword ptr [r9 + r10*4]
  cmp eax, 7
  jne 1f
  add rsi, r10
1:
  inc r10
  cmp r10, 24
  jae pi_leave
  jmp qword ptr [rip + pi_search]
pi_walk:
  lea rax, [rip + pi_nodes]
  mov qword ptr [rip + pi_at], rax
  jmp qword ptr [rip + pi_walk_next]
pi_walk_step:
  mov rdx, qword ptr [rip + pi_at]
  jmp qword ptr [rdx + 8]
pi_walk_a:
  lea rsi, [rsi + 2*rsi]
  jmp 1f
pi_walk_b:
  add rsi, 5
1:
  mov rax, qword ptr [rdx]
  test rax, rax
  jz pi_leave
  mov qword ptr [rip + pi_at], rax
  jmp qword ptr [rip + pi_walk_next]
pi_jnzb:
  movzx eax, byte ptr [rip + pi_code + 1]
  lea r9, [rip + pi_bytes]
  movzx eax, byte ptr [r9 + rax]
  test rbx, rbx
  jz pi_leave
  lea r9, [rip + pi_targets]
  mov rax, qword ptr [r9 + rax*8]
  mov qword ptr [rip + pi_next], rax
  jmp pi_leave
// Through GetLastError back to the next instruction.
pi_leave:
  push qword ptr [rip + pi_next]
  jmp qword ptr [rip + __kraftwerk_iat]
