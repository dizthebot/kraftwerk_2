// A threaded VM for vm-frame.test that keeps its registers and flags in a
// frame on the stack: the flags are merged into the old ones, branches pick
// an address with a masked flag. Operands are on the native stack.
.intel_syntax noprefix
.section .rodata
.p2align 3
handlers:
  .quad h_get, h_set, h_imm, h_add, h_sub, h_mul, h_xor
  .quad h_jz, h_jl, h_trap, h_junk, h_put, h_min, h_call, h_exit
  .quad h_once, h_putj, h_zero, h_le

.equ GET, 0            // push register n
.equ SET, 1            // pop register n
.equ IMM, 2            // push the next byte, sign-extended
.equ ADD, 3            // add, sub: set the flags
.equ SUB, 4
.equ MUL, 5
.equ XOR, 6
.equ JZ, 7             // two distances follow: one for ZF = 0, one for 1
.equ JL, 8             // the same for SF != OF
.equ TRAP, 9           // go wrong if TF is set in the virtual flags
.equ JUNK, 10          // read a byte of the frame nothing was written to
.equ PUT, 11           // pop into register 3 (ZF = 0) or 4 (1)
.equ MIN, 12           // pop b, a; push min(a, b) + b + 1
.equ CALL, 13          // pop y, x; push the result of the function that follows
.equ EXIT, 14          // pop the result; leave
.equ ONCE, 15          // pop into register 4 if it is at least 10
.equ PUTJ, 16          // PUT; go on 8 bytes further if ZF = 1
.equ ZERO, 17          // push ~a & a, a in halves of registers
.equ LE, 18            // pop a; go on 10 bytes further if a <= 28, else 1;
                       // register 5: a <= 28, 6: a < 28

.macro branch op, clear, set
  .byte \op, \clear - . - 1, \set - . - 1
.endm
.macro drop            // pop the top of the stack
  .byte SET, 5
.endm

// r = y; for (; x; --x) r = (r + x) * 3;  TF is looked at each time
code_flags:
  .byte GET, 1, SET, 2
1:
  .byte GET, 0, IMM, 0, ADD
  drop
  branch JZ, 2f, 3f
2:
  .byte GET, 2, GET, 0, ADD, TRAP, IMM, 3, MUL, SET, 2
  .byte GET, 0, IMM, 1, SUB, SET, 0
  branch JZ, 1b, 3f
3:
  .byte GET, 2, EXIT

// x < y (signed) ? x * 3 : y
code_less:
  .byte GET, 0, GET, 1, SUB
  drop
  branch JL, 1f, 2f
1:
  .byte GET, 1, EXIT
2:
  .byte GET, 0, IMM, 3, MUL, EXIT

// x + y
code_junk:
  .byte GET, 0, JUNK, GET, 1, ADD, EXIT

// registers 3, 4 = 1, 2; the one that x == y picks = x; r3 * 5 + r4
code_put:
  .byte IMM, 1, SET, 3, IMM, 2, SET, 4
  .byte GET, 0, GET, 0, GET, 1, SUB
  drop
  .byte PUT, GET, 3, IMM, 5, MUL, GET, 4, ADD, EXIT

code_min:
  .byte GET, 0, GET, 1, MIN, IMM, 3, MUL, EXIT

// r = 1; do { r = x == y ? (x * 5) ^ 1 : x ^ r; --x; } while (y < x (signed));
// the flags PUTJ looks at are those of the last iteration
code_last:
  .byte IMM, 1, SET, 2, GET, 0, GET, 1, SUB
  drop
1:
  .byte GET, 0, PUTJ
2:
  .byte GET, 3, GET, 2, XOR
  branch JZ, 3f, 3f
  .byte GET, 4, IMM, 5, MUL, IMM, 1, XOR
3:
  .byte SET, 2, GET, 0, IMM, 1, SUB, SET, 0, GET, 1, GET, 0, SUB
  drop
  branch JL, 4f, 1b
4:
  .byte GET, 2, EXIT

// x < 10 (signed) ? y : x;  register 4 is written in the second case only
code_once:
  .byte GET, 0, ONCE, GET, 0, IMM, 10, SUB
  drop
  branch JL, 1f, 2f
1:
  .byte GET, 4, EXIT
2:
  .byte GET, 1, EXIT

// x + y
code_zero:
  .byte GET, 0, ZERO, ADD, GET, 1, ADD, EXIT

// x <= 28 (unsigned) ? x * 3 : y + (x <= 28) + (x < 28)
code_le:
  .byte GET, 0, LE, 0
  .byte GET, 1, GET, 5, ADD, GET, 6, ADD, EXIT
  .byte GET, 0, IMM, 3, MUL, EXIT

// rec(x, y) = x ? rec(x - 1, y * 3 + x) ^ x : y;  TF of the caller's flags
code_rec:
  .byte TRAP, GET, 0, IMM, 0, ADD
  drop
  branch JZ, 1f, 2f
1:
  .byte GET, 0, IMM, 1, SUB, GET, 1, IMM, 3, MUL, GET, 0, ADD
  .byte CALL, 0, GET, 0, XOR, EXIT
2:
  .byte GET, 1, EXIT

.p2align 3
functions: .quad vm_rec

.text
.macro program name, code
.globl \name
.type \name, @function
\name:
  push rbx
  push r10
  push r11
  pushfq
  mov r11, rsp
  popfq
  pushfq
  and spl, -16         // only the low byte
  sub rsp, 80
  mov rbx, rsp
  mov qword ptr [rbx], rdi
  mov qword ptr [rbx + 8], rsi
  mov rax, qword ptr [r11]
  mov qword ptr [rbx + 56], rax
  lea r10, [rip + \code]
  jmp dispatch
.endm
program vm_flags, code_flags
program vm_less, code_less
program vm_junk, code_junk
program vm_put, code_put
program vm_min, code_min
program vm_once, code_once
program vm_last, code_last
program vm_rec, code_rec
program vm_zero, code_zero
program vm_le, code_le

dispatch:
  movzx eax, byte ptr [r10]
  inc r10
  lea rdx, [rip + handlers]
  push qword ptr [rdx + 8 * rax]
  ret

// Listed as a function, as handlers with unwind data are.
.type h_get, @function
h_get:
  movzx eax, byte ptr [r10]
  inc r10
  push qword ptr [rbx + 8 * rax]
  jmp dispatch
.size h_get, . - h_get

h_set:
  movzx eax, byte ptr [r10]
  inc r10
  pop qword ptr [rbx + 8 * rax]
  jmp dispatch
h_imm:
  movsx rax, byte ptr [r10]
  inc r10
  push rax
  jmp dispatch
h_add:
  pop rcx
  add qword ptr [rsp], rcx
  jmp keep_flags
h_sub:
  pop rcx
  sub qword ptr [rsp], rcx
keep_flags:
  pushfq
  pop rcx
  mov rax, qword ptr [rbx + 56]
  and ecx, 0x8d5
  and rax, ~0x8d5
  add rax, rcx
  mov qword ptr [rbx + 56], rax
  jmp dispatch
h_mul:
  pop rcx
  imul rcx, qword ptr [rsp]
  mov qword ptr [rsp], rcx
  jmp dispatch
h_xor:
  pop rcx
  xor qword ptr [rsp], rcx
  jmp dispatch

h_jz:
  mov ecx, dword ptr [rbx + 56]
  and ecx, 0x40
  shr ecx, 3
  jmp pick
h_jl:
  mov rcx, qword ptr [rbx + 56]
  mov rax, rcx
  shr rcx, 7
  shr rax, 11
  and ecx, 1
  and eax, 1
  add ecx, eax         // 2: both
  and ecx, 1
  shl ecx, 3
pick:                  // the two distances, as a table on the stack
  movsx rax, byte ptr [r10 + 1]
  lea rax, [r10 + rax + 2]
  push rax
  movsx rax, byte ptr [r10]
  lea rax, [r10 + rax + 1]
  push rax
  mov r10, qword ptr [rsp + rcx]
  add rsp, 16
  jmp dispatch

h_trap:
  mov rcx, qword ptr [rbx + 56]
  and ecx, 0x100
  add r10, rcx
  jmp dispatch
h_junk:
  mov cl, byte ptr [rbx + 48]
  or cl, 2
  and ecx, 2
  lea r10, [r10 + rcx - 2]
  jmp dispatch
h_put:
  mov rcx, qword ptr [rbx + 56]
  and ecx, 0x40
  shr ecx, 3
  pop rax
  mov qword ptr [rbx + rcx + 24], rax
  jmp dispatch
h_putj:
  mov rcx, qword ptr [rbx + 56]
  and ecx, 0x40
  shr ecx, 3
  pop rax
  mov qword ptr [rbx + rcx + 24], rax
  mov rax, qword ptr [rbx + 56] // the same flag again, encrypted
  and eax, 0x40
  shr eax, 3
  xor eax, 0x5a5a1234
  rol eax, 7
  sub eax, 0x1357
  bswap eax
  bswap eax
  add eax, 0x1357
  ror eax, 7
  xor eax, 0x5a5a1234
  add r10, rax
  jmp dispatch
h_min:
  pop rcx
  lea rdx, [rcx + 1]
  cmp qword ptr [rsp], rcx
  jl 1f
  mov qword ptr [rsp], rcx
1:
  add qword ptr [rsp], rdx
  jmp dispatch
h_once:
  pop rcx
  cmp rcx, 10
  jl 1f
  mov qword ptr [rbx + 32], rcx
1:
  jmp dispatch
h_zero:                // as `x << 32 >> 32` between the steps
  mov rax, qword ptr [rbx]
  shl rax, 32
  shr rax, 32
  not eax
  shl rax, 32
  shr rax, 32
  mov ecx, eax
  not ecx
  shl rcx, 32
  shr rcx, 32
  and ecx, eax
  push rcx
  jmp dispatch
h_le:                  // by two conditions: a < 28 | a == 28
  pop rcx
  xor eax, eax
  xor edx, edx
  cmp rcx, 28
  setb al
  sete dl
  or rax, rdx
  imul rax, rax, 10
  mov edx, 1
  test rax, rax
  cmove rax, rdx
  add r10, rax
  xor eax, eax         // the conditions once more, and one of them alone
  xor edx, edx
  cmp rcx, 28
  setb al
  mov qword ptr [rbx + 48], rax
  sete dl
  or rdx, rax
  mov qword ptr [rbx + 40], rdx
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
h_exit:
  pop rax
  mov rsp, r11
  popfq
  pop r11
  pop r10
  pop rbx
  ret
