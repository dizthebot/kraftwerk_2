// A threaded VM for vm-loop.test: virtual loops over input data, and virtual
// calls (a handler calls a function that enters the VM again, deeper in the
// stack). x, y and z are virtual registers; operands are on the stack.
.intel_syntax noprefix
.section .rodata
.p2align 3
handlers:
  .quad h_x, h_setx, h_y, h_sety, h_z, h_setz
  .quad h_imm, h_add, h_xor, h_mul, h_jz, h_jr, h_call, h_frame, h_store, h_exit
  .quad h_storex, h_dup, h_load, h_pick

.equ X, 0              // push x
.equ SETX, 1           // pop x
.equ Y, 2
.equ SETY, 3
.equ Z, 4
.equ SETZ, 5
.equ IMM, 6            // push the next byte, sign-extended
.equ ADD, 7
.equ XOR, 8
.equ MUL, 9
.equ JZ, 10            // pop; if it is 0 go on at the distance that follows
.equ JR, 11            // pop a distance, go there
.equ CALL, 12          // pop y, x; push the result of the function that follows
.equ FRAME, 13         // push a pointer to a slot of the frame
.equ STORE, 14         // pop an address, then a value to store there
.equ EXIT, 15          // pop the result; leave
.equ STOREX, 16        // store x where the top of the stack points
.equ DUP, 17            // push the top of the stack again
.equ LOAD, 18           // pop an address, push what is there
.equ PICK, 19           // pop; push a pointer to one of two slots, by whether
                        // it is 0

.macro dec reg, set    // reg -= 1
  .byte \reg, IMM, -1, ADD, \set
.endm
.macro jz to
  .byte JZ
  .byte \to - . - 1
.endm
.macro jmp_to to
  .byte IMM, 0
  jz \to
.endm

// r = y; do r = r * 3 ^ x; while (--x);   r for x = 0: y
code_single:
  .byte Y, X
  jz 2f
1:
  .byte IMM, 3, MUL, X, XOR
  dec X, SETX
  .byte X
  jz 2f
  jmp_to 1b
2:
  .byte EXIT

// r = 7; for (; x; --x) for (z = y; z; --z) r = (r + x) * 3 ^ z;
code_nested:
  .byte IMM, 7
1:
  .byte X
  jz 4f
  .byte Y, SETZ
2:
  .byte Z
  jz 3f
  .byte X, ADD, IMM, 3, MUL, Z, XOR
  dec Z, SETZ
  jmp_to 2b
3:
  dec X, SETX
  jmp_to 1b
4:
  .byte EXIT

// A state machine: z is the distance of the state's code.
// r = y; for (i = 0; x; --x, ++i) r = i % 2 ? r * 5 : r + x;
code_states:
  .byte Y, IMM, 0, SETZ
1:
  .byte X
  jz 4f
  .byte Z, JR
2:
  .byte X, ADD, IMM, 3f - 2b, SETZ
  dec X, SETX
  jmp_to 1b
3:
  .byte IMM, 5, MUL, IMM, 0, SETZ
  dec X, SETX
  jmp_to 1b
4:
  .byte EXIT

// rec(x, y) = x ? rec(x - 1, y * 5 + x) ^ x : y
code_rec:
  .byte X
  jz 1f
  .byte X, IMM, -1, ADD, Y, IMM, 5, MUL, X, ADD, CALL, 0, X, XOR, EXIT
1:
  .byte Y, EXIT

// rec(x, y) + y
code_outer:
  .byte X, Y, CALL, 0, Y, ADD, EXIT

// Pushes as many values as x says: the stack differs each time around.
code_grow:
  .byte Y, X
  jz 2f
1:
  .byte X
  dec X, SETX
  .byte X
  jz 2f
  jmp_to 1b
2:
  .byte EXIT

// Stores through y, which is an input or a pointer into the frame by then.
code_pointer:
  .byte IMM, 1
1:
  .byte X
  jz 2f
  .byte FRAME, SETY
  dec X, SETX
  jmp_to 1b
2:
  .byte X, Y, STORE, EXIT

// Stores through y inside the loop: the input at first, then the pointer.
code_alias:
  .byte IMM, 1, X
  jz 2f
1:
  .byte X, Y, STORE, FRAME, SETY
  dec X, SETX
  .byte X
  jz 2f
  jmp_to 1b
2:
  .byte EXIT

// The same with the pointer in memory.
code_merged:
  .byte X
  jz 2f
  .byte Y
1:
  .byte STOREX, SETZ, FRAME
  dec X, SETX
  .byte X
  jz 2f
  jmp_to 1b
2:
  .byte X, EXIT

// The pointer in memory walks through the frame, as far as x says.
code_walk:
  .byte X
  jz 2f
  .byte FRAME
1:
  .byte STOREX, IMM, 8, ADD
  dec X, SETX
  .byte X
  jz 2f
  jmp_to 1b
2:
  .byte X, EXIT

// Which of two jumps is taken is on the stack all the time, from the first one,
// through loops that do not care, to the last one.
// for (d = x ? 1 : 2, z = d, i = 0; i < 4; ++i)
//   for (y = x; y; --y) z = (z ^ y) * 3;
// return d == 1 ? z + 5 : z * 7;
.macro scramble        // for (y = x; y; --y) z = (z ^ y) * 3;
  .byte X, SETY
1:
  .byte Y
  jz 2f
  .byte Z, Y, XOR, IMM, 3, MUL, SETZ
  dec Y, SETY
  jmp_to 1b
2:
.endm
code_late:
  .byte X
  jz 3f
  .byte IMM, 0
  jmp_to 4f
3:
  .byte IMM, 7
4:
  .byte DUP, JR
  .byte IMM, 1, SETZ   // at 0, seven bytes
  jmp_to 5f
  .byte IMM, 2, SETZ   // at 7
5:
  scramble
  scramble
  scramble
  scramble
  .byte JR
  .byte Z, IMM, 5, ADD, EXIT, EXIT, EXIT
  .byte Z, IMM, 7, MUL, EXIT

// Where a jump behind the loop goes to is written in it, by what a test says
// that is always the same: d is one of two there.
// z = (y + 7) ^ x; for (d = 0, i = x; i; --i) d = x == z ? 6 : 0;
// return (d ? z + 5 : z) * 3;
.macro slot n
  .byte FRAME, IMM, 8 * \n, ADD
.endm
code_behind:
  .byte Y, IMM, 7, ADD, X, XOR, SETZ, IMM, 0
  slot 0
  .byte STORE, X
  slot 1
  .byte STORE
1:
  slot 1
  .byte LOAD
  jz 4f
  .byte X, Z, XOR
  jz 2f
  .byte IMM, 0
  slot 0
  .byte STORE
  jmp_to 3f
2:
  .byte IMM, 6
  slot 0
  .byte STORE
3:
  slot 1
  .byte LOAD, IMM, -1, ADD
  slot 1
  .byte STORE
  jmp_to 1b
4:
  slot 0
  .byte LOAD, JR
  .byte Z, SETZ        // at 0, six bytes
  jmp_to 5f
  .byte Z, IMM, 5, ADD, SETZ
5:
  .byte Z, IMM, 3, MUL, EXIT

// Where to store is on the stack: a slot of the frame, and one of two by a
// condition the next time around.
// p = &a; for (; x; --x) p = y ? &a : &b; a = 0; *p = 5; return a;
code_picked:
  .byte IMM, 0, FRAME, STORE, IMM, 5, FRAME
1:
  .byte X
  jz 2f
  .byte SETZ, Y, PICK
  dec X, SETX
  jmp_to 1b
2:
  .byte STORE, FRAME, LOAD, EXIT

.p2align 3
functions: .quad vm_rec

.text
.macro program name, code
.globl \name
.type \name, @function
\name:
  push r8
  push r9
  push r10
  push r11
  push r12
  mov r11, rsp
  mov r8, rdi
  mov r9, rsi
  xor r12d, r12d
  lea r10, [rip + \code]
  jmp dispatch
.endm
program vm_single, code_single
program vm_nested, code_nested
program vm_states, code_states
program vm_rec, code_rec
// No virtual machine: as long as the string at rdi has other characters than
// the two, each is another way on.
.globl native_scan
.type native_scan, @function
native_scan:
1:
  movzx eax, byte ptr [rdi]
  inc rdi
  cmp al, 0x20
  je 2f
  cmp al, 0x09
  jne 1b
  inc rsi
2:
  mov byte ptr [rsi], al
  cmp byte ptr [rdi], 0
  jne 1b
  ret
.size native_scan, . - native_scan
program vm_outer, code_outer
program vm_grow, code_grow
program vm_pointer, code_pointer
program vm_alias, code_alias
program vm_merged, code_merged
program vm_walk, code_walk
program vm_late, code_late
program vm_picked, code_picked
program vm_behind, code_behind

dispatch:
  movzx eax, byte ptr [r10]
  inc r10
  lea rdx, [rip + handlers]
  jmp qword ptr [rdx + 8 * rax]

h_x:
  push r8
  jmp dispatch
h_setx:
  pop r8
  jmp dispatch
h_y:
  push r9
  jmp dispatch
h_sety:
  pop r9
  jmp dispatch
h_z:
  push r12
  jmp dispatch
h_setz:
  pop r12
  jmp dispatch
h_imm:
  movsx rax, byte ptr [r10]
  inc r10
  push rax
  jmp dispatch
h_add:
  pop rcx
  add qword ptr [rsp], rcx
  jmp dispatch
h_xor:
  pop rcx
  xor qword ptr [rsp], rcx
  jmp dispatch
h_mul:
  pop rcx
  imul rcx, qword ptr [rsp]
  mov qword ptr [rsp], rcx
  jmp dispatch
h_jz:
  pop rcx
  movsx rax, byte ptr [r10]
  inc r10
  xor edx, edx
  test rcx, rcx
  cmovne rax, rdx
  add r10, rax
  jmp dispatch
h_jr:
  pop rax
  add r10, rax
  jmp dispatch
h_call:
  movzx eax, byte ptr [r10]
  inc r10
  lea rdx, [rip + functions]
  pop rsi
  pop rdi
  call qword ptr [rdx + 8 * rax]
  push rax
  jmp dispatch
h_frame:
  lea rax, [r11 + 8]
  push rax
  jmp dispatch
h_store:
  pop rax
  pop rcx
  mov qword ptr [rax], rcx
  jmp dispatch
h_storex:
  mov rax, qword ptr [rsp]
  mov qword ptr [rax], r8
  jmp dispatch
h_pick:
  pop rcx
  xor eax, eax
  test rcx, rcx
  sete al
  lea rax, [r11 + 8 * rax + 8]
  push rax
  jmp dispatch
h_load:
  pop rax
  push qword ptr [rax]
  jmp dispatch
h_dup:
  push qword ptr [rsp]
  jmp dispatch
h_exit:
  pop rax
  mov rsp, r11
  pop r12
  pop r11
  pop r10
  pop r9
  pop r8
  ret
