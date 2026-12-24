// A virtual machine entered for each instruction, for vm-entries.test. It
// searches a list for the piece of its code the instruction is in, always the
// same way here, and reads the instruction, 12 bytes, with loads of 8.
.intel_syntax noprefix
.section .rodata
.p2align 3
handlers:
  .quad h_add, h_xor, h_mul, h_dec, h_set

.equ ADD, 0            // a += b
.equ XOR, 1            // a ^= b
.equ MUL, 2            // a *= the number b
.equ DEC, 3            // a -= the number b; sets the flags
.equ SET, 4            // a = the number b

// Saved registers, by their place on the stack (the flags are at 8).
.equ RAX, 7
.equ RCX, 6
.equ RSI, 3
.equ RDI, 2

.macro insn op, a, b
  .long \op, \a, \b
.endm

.p2align 3
other:
  .fill 36, 4, 0
code:
  insn ADD, RAX, RDI       // 0
  insn XOR, RAX, RDI       // 1
  insn MUL, RAX, 3         // 2
  insn DEC, RDI, 1         // 3
  insn DEC, RSI, 1         // 4
  insn XOR, RAX, RSI       // 5
  insn MUL, RSI, 5         // 6
  insn ADD, RSI, RDI       // 7
  insn MUL, RAX, 7         // 8
  insn SET, RAX, 1         // 9
  insn ADD, RAX, RCX       // 10

// Pieces: the first number behind them, where they start.
.p2align 3
pieces:
  .irp i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
  .long \i, 0
  .quad other
  .endr
  .long 100, 0
  .quad code

.data
.p2align 3
last: .quad 0
unused: .quad 0

.equ FIRST, 20         // of the program's instructions

.text
.macro vm n
  push FIRST + \n
  call enter
.endm

// r = y; for (; x; --x) r = (r ^ x) * 3;
.globl wide_loop
.type wide_loop, @function
wide_loop:
  mov rax, rsi
  test rdi, rdi
  je 2f
1:
  vm 1
  vm 2
  vm 3
  jne 1b
2:
  ret
.size wide_loop, . - wide_loop

// r = 1; for (; x; --x) for (z = y; z; --z) r = (r + x) * 3 ^ z;
.globl wide_nested
.type wide_nested, @function
wide_nested:
  mov r10, rsi
  vm 9
  test rdi, rdi
  je 4f
1:
  mov rsi, r10
  test rsi, rsi
  je 3f
2:
  vm 0
  vm 2
  vm 5
  vm 4
  jne 2b
3:
  vm 3
  jne 1b
4:
  ret
.size wide_nested, . - wide_nested

// rec(x, y) = x ? rec(x - 1, y * 5 + x) ^ x : y
.globl wide_rec
.type wide_rec, @function
wide_rec:
  mov rax, rsi
  test rdi, rdi
  je 1f
  push rdi
  vm 6
  vm 7
  vm 3
  call wide_rec
  pop rdi
  vm 1
1:
  ret
.size wide_rec, . - wide_rec

// Calls a function of the machine that is another one than itself.
.globl wide_outer
.type wide_outer, @function
wide_outer:
  push rsi
  vm 7
  call wide_rec
  pop rcx
  vm 10
  ret
.size wide_outer, . - wide_outer

// The same, and exchanges x with what is in a global. What its caller has on the stack stays
// known after a call of it, here the number of the next instruction, though it
// is handed the address of that.
.globl wide_last
.type wide_last, @function
wide_last:
  mov rax, rsi
  test rdi, rdi
  je 1f
  push rdi
  vm 6
  xor rsi, qword ptr [rip + last]
  mov qword ptr [rip + last], rdi
  vm 7
  vm 3
  call wide_last
  pop rdi
  vm 1
1:
  ret
.size wide_last, . - wide_last

.globl wide_keep
.type wide_keep, @function
wide_keep:
  push FIRST + 10
  push rsi
  mov qword ptr [rip + last], rsi
  vm 7
  lea rdx, [rsp + 8]
  call wide_last
  pop rcx
  call enter
  xor rax, qword ptr [rip + last]
  ret
.size wide_keep, . - wide_keep

// Here the global holds such an address afterwards, and the function called
// next changes the number on the stack through it: 77 if x, else 5.
.globl wide_leak
.type wide_leak, @function
wide_leak:
  mov rsi, rdi
  lea rax, [rip + unused]
  mov qword ptr [rip + last], rax
  xor eax, eax
  push 5
  mov rdi, rsp
  vm 5
  call wide_store
  call poke
  pop rcx
  mov eax, 0
  vm 10
  ret
.size wide_leak, . - wide_leak

// store(x, y) { if (y) { r ^= y; last = x; store(x, y - 1); r ^= y - 1; } }
.globl wide_store
.type wide_store, @function
wide_store:
  test rsi, rsi
  je 1f
  push rsi
  vm 5
  mov qword ptr [rip + last], rdi
  vm 4
  call wide_store
  vm 5
  pop rsi
1:
  ret
.size wide_store, . - wide_store

.type poke, @function
poke:
  mov rax, qword ptr [rip + last]
  mov qword ptr [rax], 77
  ret
.size poke, . - poke

// Which instruction is next was decided one round before: by one bit.
// r = y; c = 0; for (; x; --x) { r = c ? r * 7 : r * 3; c = r >> 5 & 1; }
.globl wide_choice
.type wide_choice, @function
wide_choice:
  mov rax, rsi
  xor ecx, ecx
  test rdi, rdi
  je 2f
1:
  lea r8, [rcx + 2*rcx]
  lea r8, [r8 + r8 + FIRST + 2]
  push r8
  call enter
  mov rcx, rax
  shr rcx, 5
  and ecx, 1
  vm 3
  jne 1b
2:
  ret
.size wide_choice, . - wide_choice

.type enter, @function
enter:
  pushfq
  push rax
  push rcx
  push rdx
  push rbx
  push rsi
  push rdi
  push r8
  push r9
  mov r8, qword ptr [rsp + 8*10]
  lea rdx, [rip + pieces]
1:
  mov eax, dword ptr [rdx]
  cmp r8d, eax
  jb 2f
  add rdx, 16
  jmp 1b
2:
  mov rbx, qword ptr [rdx + 8]
  sub r8, FIRST
  lea r8, [r8 + 2*r8]
  lea rbx, [rbx + 4*r8]
  mov rcx, qword ptr [rbx]
  mov rdx, qword ptr [rbx + 4]
  mov ecx, ecx
  lea rbx, [rip + handlers]
  mov eax, edx
  shr rdx, 32
  jmp qword ptr [rbx + 8*rcx]

h_add:
  mov rcx, qword ptr [rsp + 8*rdx]
  add qword ptr [rsp + 8*rax], rcx
  jmp leave
h_xor:
  mov rcx, qword ptr [rsp + 8*rdx]
  xor qword ptr [rsp + 8*rax], rcx
  jmp leave
h_mul:
  imul rdx, qword ptr [rsp + 8*rax]
  mov qword ptr [rsp + 8*rax], rdx
  jmp leave
h_dec:
  sub qword ptr [rsp + 8*rax], rdx
  pushfq
  pop rcx
  mov qword ptr [rsp + 8*8], rcx
  jmp leave
h_set:
  mov qword ptr [rsp + 8*rax], rdx
leave:
  pop r9
  pop r8
  pop rdi
  pop rsi
  pop rbx
  pop rdx
  pop rcx
  pop rax
  popfq
  ret 8
.size enter, . - enter
