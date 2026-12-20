// `pop m` with an address based on rsp: rsp is incremented first.
.intel_syntax noprefix
.text
.globl pop_mem
.type pop_mem, @function
pop_mem:                       // returns 3 * 256 + 2
  push 1
  push 2
  push 3
  pop qword ptr [rsp + 8]      // over the 1
  pop rax
  pop rcx
  shl rcx, 8
  or rax, rcx
  ret
.globl pop_index
.type pop_index, @function
pop_index:
  push rdi
  push rsi
  push rdx
  mov eax, 1
  pop qword ptr [rsp + 8 * rax]
  pop rax
  pop rcx
  sub rax, rcx                 // rsi - rdx
  ret
.globl pop_top
.type pop_top, @function
pop_top:
  push rdi
  push rsi
  pop qword ptr [rsp]
  pop rax                      // rsi
  ret
.globl pop_word
.type pop_word, @function
pop_word:
  push rdi
  sub rsp, 2
  mov word ptr [rsp], si
  pop word ptr [rsp + 2]       // bytes 2 and 3 of rdi
  pop rax
  ret
.globl pop_rsp
.type pop_rsp, @function
pop_rsp:
  mov rax, rsp
  push rdi
  push rax
  pop rsp                      // the popped value, not incremented
  ret
