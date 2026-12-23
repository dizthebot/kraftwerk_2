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

# Helpers that read a register no argument is passed in: one stores it, one
# hands it on in another, one is reached by a jump.
.type put_r10, @function
put_r10:
  mov byte ptr [rdi], r10b
  ret
.size put_r10, . - put_r10

.type hand_r10, @function
hand_r10:
  lea r9, [r10 + 3]
  ret
.size hand_r10, . - hand_r10

.type low_al, @function
low_al:
  test edi, edi
  sete al
  ret
.size low_al, . - low_al

.globl stores
.type stores, @function
stores:
  lea r10, [rsi + 5]
  call put_r10
  xor eax, eax
  ret
.size stores, . - stores

.globl hands
.type hands, @function
hands:
  lea r10, [rsi + 5]
  call hand_r10
  mov rax, r9
  ret
.size hands, . - hands

.globl jumps
.type jumps, @function
jumps:
  lea r10, [rsi + 9]
  xor eax, eax
  push rax
  pop rax
  jmp put_r10
.size jumps, . - jumps

# Keeps to the convention: the rest of rax after `sete al` is nobody's.
.globl plain
.type plain, @function
plain:
  lea rax, [rsi + 77]
  call low_al
  movzx eax, al
  ret
.size plain, . - plain

# Saves rbx, gives an address of its frame away, restores rbx: the call
# could have written the slot as far as the promotion of the stack can tell,
# but rbx is kept. The second one writes the slot itself.
.type fills, @function
fills:
  mov qword ptr [rdi], rsi
  ret
.size fills, . - fills

.type spills, @function
spills:
  push rbx
  sub rsp, 16
  mov rbx, rsi
  lea rdi, [rsp]
  call fills
  lea rax, [rbx + 1]
  add rax, qword ptr [rsp]
  add rsp, 16
  pop rbx
  ret
.size spills, . - spills

.type swaps, @function
swaps:
  push rbx
  sub rsp, 16
  lea rdi, [rsp]
  call fills
  mov qword ptr [rsp + 16], rsi
  add rsp, 16
  pop rbx
  ret
.size swaps, . - swaps

.globl around
.type around, @function
around:
  push rbx
  mov rbx, rdi
  call spills
  add rax, rbx
  pop rbx
  ret
.size around, . - around

.globl swapped
.type swapped, @function
swapped:
  push rbx
  mov rbx, rdi
  call swaps
  mov rax, rbx
  pop rbx
  ret
.size swapped, . - swapped

# Results no convention knows: a flag that decides a branch, and a register
# that is called.
.type is_zero, @function
is_zero:
  cmp qword ptr [rdi], 0
  ret
.size is_zero, . - is_zero

.type get_rcx, @function
get_rcx:
  mov rcx, qword ptr [rdi]
  ret
.size get_rcx, . - get_rcx

.globl branches
.type branches, @function
branches:
  call is_zero
  je 1f
  mov dword ptr [rdi], 111
  mov eax, 1
  ret
1:
  mov dword ptr [rdi], 222
  mov eax, 2
  ret
.size branches, . - branches

.globl through
.type through, @function
through:
  push rbx
  mov rbx, rdi
  call get_rcx
  call rcx
  mov dword ptr [rbx], 333
  pop rbx
  ret
.size through, . - through
