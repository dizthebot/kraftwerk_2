/* A table address computed through the stack pointer and back, as
   protected code does: (888 - rsp) + (rsp - 888) + table. */
const unsigned long table[2] = {0x1122334455667788UL, 0};
__attribute__((naked, noinline)) unsigned long cancel_load(void) {
  __asm__("mov $888, %rax\n"
          "sub %rsp, %rax\n"
          "lea -888(%rsp), %rcx\n"
          "add %rcx, %rax\n"
          "lea table(%rip), %rcx\n"
          "add %rcx, %rax\n"
          "mov (%rax), %rax\n"
          "ret\n");
}
void _start(void) { cancel_load(); }
