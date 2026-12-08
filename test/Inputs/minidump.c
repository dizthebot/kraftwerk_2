// A program with state only a memory dump has; see minidump.test.
int key = 0x1234;
int __kraftwerk_iat[1];
int get_key(void) { return key ^ 0x55; }
unsigned heap_value(void) { return *(volatile unsigned *)0x20000010; }
unsigned build(void) { return *(volatile unsigned *)0x7ffe0260; }
