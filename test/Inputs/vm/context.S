// A virtual machine whose context is a writable global, not on the stack:
// the virtual registers, the spilled stack pointer and flags live there.
.intel_syntax noprefix

.section .rodata
.balign 8
onejump_to:
  .quad 0, dispatch
handlers:
  .quad h_x, h_y, h_add, h_exit, h_slot, h_ones, h_wide, h_copy, h_paths
  .quad h_hidden, h_narrow, h_many, h_one, h_two, h_same, h_align, h_far
  .quad h_zero, h_twice, h_again, h_bit, h_nop, h_turn, h_pick, h_pick2
  .quad h_spread, h_out, h_outsel, h_spflags, h_onejump, h_onego
  .quad h_outmany
code_plain:  .byte 0, 1, 2, 3            // x + y
code_slot:   .byte 0, 1, 4, 2, 3         // the top goes through a slot
code_ones:   .byte 0, 1, 5, 2, 3
code_wide:   .byte 0, 1, 6, 2, 3
code_copy:   .byte 0, 1, 7, 2, 3
code_paths:  .byte 0, 1, 8, 2, 3
code_hidden: .byte 0, 1, 9, 2, 3
code_narrow: .byte 0, 1, 10, 2, 3
code_many:   .byte 0, 1, 11, 2, 3
code_same:   .byte 0, 1, 12, 13, 14, 2, 3
code_align:  .byte 0, 1, 15, 2, 3
code_far:    .byte 0, 1, 16, 2, 3
code_twice:  .byte 0, 1, 17, 21, 18, 2, 3
code_again:  .byte 0, 1, 17, 21, 19, 2, 3
code_bit:    .byte 0, 1, 20, 2, 3
code_turn:   .byte 0, 1, 22, 2, 3
code_pick:   .byte 0, 1, 23, 2, 3
code_pick2:  .byte 0, 1, 24, 2, 3
code_spread: .byte 0, 1, 25, 2, 3
code_out:    .byte 0, 1, 2, 26, 3      // x + y, also written to [rdx + 2]
code_outsel: .byte 0, 1, 2, 27, 3      // ... or to `far`, by the low bit
code_spflags: .byte 0, 1, 28, 2, 3
code_onejump: .byte 0, 1, 29, 30, 2, 3
code_outmany: .byte 0, 1, 2, 31, 3     // ... or to one of two globals

.bss
.balign 16
context:
  .zero 256
.set c_sp, 0          // rsp at entry
.set c_vsp, 8         // the virtual stack pointer, an address in the frame
.set c_x, 16
.set c_y, 24
.set c_slots, 32      // 4 slots
.set c_flag, 96
.set c_junk, 104
.set c_next, 112      // where h_onego goes on

// Data of its own, far from the context.
.balign 16
  .zero 8192
far:
  .zero 16

.text
.macro program name, code
.globl \name
.type \name, @function
\name:
  lea r10, [rip + context]
  mov qword ptr [r10 + c_sp], rsp
  mov qword ptr [r10 + c_x], rdi
  mov qword ptr [r10 + c_y], rsi
  mov qword ptr [r10 + c_junk], rdx
  sub rsp, 128
  lea rax, [rsp + 128]
  mov qword ptr [r10 + c_vsp], rax
  lea r11, [rip + \code]
  jmp dispatch
.endm
program ctx_plain, code_plain
program ctx_slot, code_slot
program ctx_ones, code_ones
program ctx_wide, code_wide
program ctx_copy, code_copy
program ctx_paths, code_paths
program ctx_hidden, code_hidden
program ctx_narrow, code_narrow
program ctx_many, code_many
program ctx_same, code_same
program ctx_align, code_align
program ctx_far, code_far
program ctx_twice, code_twice
program ctx_again, code_again
program ctx_bit, code_bit
program ctx_turn, code_turn
program ctx_pick, code_pick
program ctx_pick2, code_pick2
program ctx_spread, code_spread
program ctx_out, code_out
program ctx_outsel, code_outsel
program ctx_spflags, code_spflags
program ctx_onejump, code_onejump
program ctx_outmany, code_outmany

// After the virtual machine: a function finds the frame by the context and
// writes to it.
.globl ctx_escape
.type ctx_escape, @function
ctx_escape:
  push rsi
  lea rax, [rip + 1f]
  push rax
  lea r10, [rip + context]
  mov qword ptr [r10 + c_sp], rsp
  mov qword ptr [r10 + c_x], rdi
  mov qword ptr [r10 + c_y], rsi
  sub rsp, 128
  lea rax, [rsp + 128]
  mov qword ptr [r10 + c_vsp], rax
  lea r11, [rip + code_plain]
  jmp dispatch
1:
  call poke
  pop rax
  ret
.size ctx_escape, . - ctx_escape
.globl poke
.type poke, @function
poke:
  mov rax, qword ptr [rip + context + c_sp]
  add qword ptr [rax + 8], 5
  ret
.size poke, . - poke

dispatch:
  movzx eax, byte ptr [r11]
  inc r11
  lea rdx, [rip + handlers]
  jmp qword ptr [rdx + 8 * rax]

.macro vpush reg
  mov r9, qword ptr [r10 + c_vsp]
  sub r9, 8
  mov qword ptr [r9], \reg
  mov qword ptr [r10 + c_vsp], r9
.endm
.macro vpop reg
  mov r9, qword ptr [r10 + c_vsp]
  mov \reg, qword ptr [r9]
  add r9, 8
  mov qword ptr [r10 + c_vsp], r9
.endm

h_x:
  mov rax, qword ptr [r10 + c_x]
  vpush rax
  jmp dispatch
h_y:
  mov rax, qword ptr [r10 + c_y]
  vpush rax
  jmp dispatch
h_add:
  vpop rax
  vpop rcx
  add rax, rcx
  vpush rax
  jmp dispatch
h_exit:
  vpop rax
  mov rsp, qword ptr [r10 + c_sp]
  ret

// The top also goes to the caller's buffer (the third argument, kept in the
// context): a store through a pointer the caller passed. The next handler
// reads the virtual stack pointer from the context again.
h_out:
  mov r9, qword ptr [r10 + c_vsp]
  mov rax, qword ptr [r9]
  mov rcx, qword ptr [r10 + c_junk]
  mov qword ptr [rcx + 2], rax
  jmp dispatch

// The same, or to `far` when the pointer is odd: the store may write that
// global, the others stay known.
h_outsel:
  mov r9, qword ptr [r10 + c_vsp]
  mov rax, qword ptr [r9]
  mov rcx, qword ptr [r10 + c_junk]
  lea r8, [rip + far - 2]
  test cl, 1
  cmovnz rcx, r8
  mov qword ptr [rcx + 2], rax
  jmp dispatch

// The same, or to one of two globals when the pointer is odd: the parity of
// 48 bits of x says which one, so there are 2^48 ways through the choices, of
// which every two share what follows.
h_outmany:
  mov r9, qword ptr [r10 + c_vsp]
  mov rax, qword ptr [r9]
  mov rdx, qword ptr [r10 + c_x]
  lea r8, [rip + far - 2]
  lea r9, [rip + far + 6]
  .set bit, 0
  .rept 48
  bt rdx, bit
  mov rsi, r8
  cmovc r8, r9
  cmovc r9, rsi
  .set bit, bit + 1
  .endr
  mov rcx, qword ptr [r10 + c_junk]
  test cl, 1
  cmovnz rcx, r8
  mov qword ptr [rcx + 2], rax
  jmp dispatch

// Junk chooses the slot: written there, read back from there.
h_slot:
  vpop rax
  mov rcx, qword ptr [r10 + c_junk]
  mov r8d, 8
  xor edx, edx
  test cl, 4
  cmovne rdx, r8
  mov r8d, 16
  test cl, 2
  cmovne rdx, r8
  mov qword ptr [r10 + rdx + c_slots], rax
  mov r8, qword ptr [r10 + rdx + c_slots]
  vpush r8
  jmp dispatch

// A flag of -1, 0 or 1 set in branches says which slot has the value.
h_ones:
  vpop rax
  mov byte ptr [r10 + c_flag], 0
  test byte ptr [r10 + c_junk], 1
  je 1f
  mov byte ptr [r10 + c_flag], -1
  jmp 2f
1:
  test byte ptr [r10 + c_junk], 8
  je 2f
  mov byte ptr [r10 + c_flag], 1
2:
  cmp byte ptr [r10 + c_flag], -1
  jne 3f
  mov qword ptr [r10 + c_slots], rax
  jmp 4f
3:
  mov qword ptr [r10 + c_slots + 8], rax
4:
  xor ecx, ecx
  cmp byte ptr [r10 + c_flag], -1
  je 5f
  mov rcx, qword ptr [r10 + c_slots + 8]
  jmp 6f
5:
  mov rcx, qword ptr [r10 + c_slots]
6:
  vpush rcx
  jmp dispatch

// An address in the frame goes to one of two slots.
h_wide:
  mov rax, qword ptr [r10 + c_vsp]
  test byte ptr [r10 + c_junk], 16
  je 1f
  mov qword ptr [r10 + c_slots], rax
  mov qword ptr [r10 + c_slots + 8], 0
  jmp 2f
1:
  mov qword ptr [r10 + c_slots], rax
  mov qword ptr [r10 + c_slots + 8], 1
2:
  mov rax, qword ptr [r10 + c_slots]
  mov rcx, qword ptr [rax]
  mov qword ptr [rax], rcx
  jmp dispatch

// The virtual stack moves down by a copy from its end.
h_copy:
  mov rsi, qword ptr [r10 + c_vsp]
  lea rdi, [rsi - 32]
  mov qword ptr [r10 + c_vsp], rdi
  add rsi, 15
  add rdi, 15
  mov ecx, 16
  std
  rep movsb
  cld
  jmp dispatch

// Two ways through code in pieces that jump to each other.
h_paths:
  mov rcx, qword ptr [r10 + c_junk]
  test cl, 32
  je 1f
  xor ecx, 0x1234
  lea rax, [rip + piece_a]
  jmp rax
1:
  add ecx, 0x77
  lea rax, [rip + piece_b]
  jmp rax
.balign 16
piece_a:
  mov dword ptr [r10 + c_slots], ecx
  lea rax, [rip + piece_c]
  push rax
  ret
.balign 16
piece_b:
  rol ecx, 3
  mov dword ptr [r10 + c_slots], ecx
  lea rax, [rip + piece_d]
  jmp rax
.balign 16
piece_c:
  xor ecx, ecx
  lea rax, [rip + dispatch]
  jmp rax
.balign 16
piece_d:
  lea rax, [rip + piece_c]
  jmp rax

// The address of the top as the sum of what it shares with junk and not.
h_hidden:
  mov rax, qword ptr [r10 + c_vsp]
  mov rcx, qword ptr [r10 + c_junk]
  mov rdx, rax
  xor rdx, rcx
  and rcx, rax
  lea rdx, [rdx + 2 * rcx]
  sub rdx, qword ptr [r10 + c_junk]
  mov rcx, qword ptr [rdx]
  not rcx
  not rcx
  mov qword ptr [rdx], rcx
  jmp dispatch

// A byte of a stack address in the context; its low bits are fixed.
h_narrow:
  mov rax, qword ptr [r10 + c_sp]
  mov byte ptr [r10 + c_flag], al
  movzx ecx, byte ptr [r10 + c_flag]
  and ecx, 7
  add r11, rcx
  jmp dispatch

// Many more branches than a piece of lifted code has blocks.
h_many:
  mov dword ptr [r10 + c_flag], 0
  mov r8, qword ptr [r10 + c_junk]
.rept 120
  ror r8, 1
  test r8b, 1
  je 1f
  inc dword ptr [r10 + c_flag]
1:
.endr
  mov ecx, dword ptr [r10 + c_flag]
  mov dword ptr [r10 + c_slots], ecx
  jmp dispatch

// x - x is never anything but 0, also with x computed twice (in handlers of
// their own) and the difference written with complements.
h_one:
  mov rax, qword ptr [r10 + c_x]
  shr rax, 8
  mov qword ptr [r10 + c_slots], rax
  jmp dispatch
h_two:
  mov rax, qword ptr [r10 + c_x]
  shr rax, 8
  mov qword ptr [r10 + c_slots + 8], rax
  jmp dispatch
h_same:
  mov edx, dword ptr [r10 + c_slots]
  not edx
  add edx, dword ptr [r10 + c_slots + 8]
  not edx
  test edx, edx
  jne 1f
  jmp dispatch
1:
  ud2

// The address of the top through its low bits: the top is 8 more than a
// multiple of 16 (as the stack pointer at entry), so vsp ^ 8 is vsp - 8.
h_align:
  mov rax, qword ptr [r10 + c_vsp]
  xor rax, 8
  mov rcx, qword ptr [rax + 8]
  not rcx
  not rcx
  mov qword ptr [rax + 8], rcx
  jmp dispatch

// Junk chooses one of two slots of other data: written there, read back.
h_far:
  vpop rax
  lea rdx, [rip + far]
  lea r8, [rip + far + 8]
  test byte ptr [r10 + c_junk], 4
  cmovne rdx, r8
  mov qword ptr [rdx], rax
  mov r8, qword ptr [rdx]
  vpush r8
  jmp dispatch

// A virtual branch on x == 0: the next instruction runs only then. The flag
// says which way it went (2: x is 0).
h_zero:
  cmp qword ptr [r10 + c_x], 0
  jne 1f
  mov byte ptr [r10 + c_flag], 2
  jmp dispatch
1:
  mov byte ptr [r10 + c_flag], 1
  inc r11
  jmp dispatch
h_nop:
  jmp dispatch

// The same test again, computed another way: (x != 0) + flag is always 2,
// which only the branch taken before tells.
h_twice:
  mov rax, qword ptr [r10 + c_x]
  mov rcx, rax
  neg rcx
  or rcx, rax
  shr rcx, 63
  movzx edx, byte ptr [r10 + c_flag]
  add ecx, edx
  cmp ecx, 2
  je dispatch
  ud2

// The top, or the slot below it when x != 0: one slot on each way of the
// branch before.
h_again:
  mov rax, qword ptr [r10 + c_x]
  mov rcx, rax
  neg rcx
  or rcx, rax
  shr rcx, 63
  shl rcx, 3
  mov rax, qword ptr [r10 + c_vsp]
  sub rax, rcx
  mov rcx, qword ptr [rax]
  not rcx
  not rcx
  mov qword ptr [rax], rcx
  jmp dispatch

// Bit 3 of the stack pointer at entry times an odd number: 8 times anything
// odd is 8 more than a multiple of 16, and the calling convention makes the
// stack pointer so. The other way cannot happen.
h_bit:
  mov rax, qword ptr [r10 + c_sp]
  mov rcx, qword ptr [r10 + c_junk]
  or rcx, 1
  imul rax, rcx
  test al, 8
  jne dispatch
  ud2

// The top turned left and back right by a junk count (a remainder of the
// width in the rotation).
// Junk branches on the flags of stack pointer arithmetic: a user-mode stack
// is in the lower half, far from 0, so `rsp + 32` is neither negative nor
// zero and does not overflow. The other way jumps where an argument says,
// which nothing resolves.
// A table slot chosen by a condition (with more inputs than the prover takes:
// thirteen loads through an argument), from which a shift leaves the same
// slot of a table either way: the slot is read as a constant, and h_onego
// jumps there (a jump in the same handler would lift as a jump table).
h_onejump:
  mov rcx, qword ptr [rsi]
  xor rcx, qword ptr [rsi + 8]
  xor rcx, qword ptr [rsi + 16]
  xor rcx, qword ptr [rsi + 24]
  xor rcx, qword ptr [rsi + 32]
  xor rcx, qword ptr [rsi + 40]
  xor rcx, qword ptr [rsi + 48]
  xor rcx, qword ptr [rsi + 56]
  xor rcx, qword ptr [rsi + 64]
  xor rcx, qword ptr [rsi + 72]
  xor rcx, qword ptr [rsi + 80]
  xor rcx, qword ptr [rsi + 88]
  xor rcx, qword ptr [rsi + 96]
  // c ? 2 : !c * 3 with c a compare, the shape a protector's decoding
  // leaves.
  cmp rcx, 0x1234
  setne al
  movzx eax, al
  lea eax, [rax + 2 * rax]
  mov edx, 2
  cmove eax, edx
  shr eax, 1
  lea rdx, [rip + onejump_to]
  mov rax, qword ptr [rdx + 8 * rax]
  mov qword ptr [r10 + c_next], rax
  jmp dispatch

h_onego:
  jmp qword ptr [r10 + c_next]

h_spflags:
  mov rax, rsp
  add rax, 32
  js 1f
  jo 1f
  jz 1f
  // ~(rsi | rsp) + k is 0 only if rsi | rsp is k - 1: never for a k below
  // the first megabyte, since rsi | rsp is at least rsp.
  mov rax, rsi
  or rax, rsp
  not rax
  add rax, 0x1000
  jz 1f
  // One of two constants shifted, neither of them to 0.
  mov eax, 0x12340000
  mov ecx, 0x5670000
  test rsi, rsi
  cmovz eax, ecx
  shl eax, 4
  jz 1f
  jmp dispatch
1:
  jmp rsi

h_turn:
  mov rax, qword ptr [r10 + c_vsp]
  mov rcx, qword ptr [r10 + c_junk]
  rol rax, cl
  ror rax, cl
  mov rcx, qword ptr [rax]
  not rcx
  not rcx
  mov qword ptr [rax], rcx
  jmp dispatch

// The top or another address, chosen by the bit of h_bit: always the top.
h_pick:
  mov rax, qword ptr [r10 + c_sp]
  mov rcx, qword ptr [r10 + c_junk]
  or rcx, 1
  imul rax, rcx
  mov rdx, qword ptr [r10 + c_vsp]
  mov r8, rdx
  xor r8, 0x5550
  test al, 8
  cmove rdx, r8
  mov rcx, qword ptr [rdx]
  not rcx
  not rcx
  mov qword ptr [rdx], rcx
  jmp dispatch

// The same choice between two computed addresses, then computed on: the
// choice is inside the address.
h_pick2:
  mov rax, qword ptr [r10 + c_sp]
  mov rcx, qword ptr [r10 + c_junk]
  or rcx, 1
  imul rax, rcx
  mov rdx, qword ptr [r10 + c_vsp]
  mov r8, rdx
  xor rdx, 8
  xor r8, 0x5550
  test al, 8
  cmove rdx, r8
  xor rdx, 8
  mov rcx, qword ptr [rdx]
  not rcx
  not rcx
  mov qword ptr [rdx], rcx
  jmp dispatch

// A store to a slot of the context whose address has junk on 14 bits of
// the input in it, each `pick(a, b) ^ pick(b, a) ^ a ^ b` with `a` and `b`
// computed from the input: more inputs than a proof usually takes, and all
// cancel. Forgetting the context there
// loses the virtual stack pointer.
h_spread:
  mov rcx, qword ptr [r10 + c_junk]
  lea rdx, [r10 + c_slots + 8]
.irp bit, 0, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43
  mov r8, rcx
  mov r9, rcx
  xor r9, 0x101 * \bit + 0x40
  bt rcx, \bit
  mov rax, r8
  cmovc rax, r9
  mov rdi, r9
  cmovc rdi, r8
  xor rdx, rax
  xor rdx, rdi
  xor rdx, r8
  xor rdx, r9
.endr
  mov rax, qword ptr [r10 + c_x]
  mov qword ptr [rdx], rax
  jmp dispatch
