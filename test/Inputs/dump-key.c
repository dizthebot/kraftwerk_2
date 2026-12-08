// A key in writable data: a memory-layout dump folds it (see
// pe-memory-dump.test), a normal image keeps the load.
int key = 0x1234;
int __kraftwerk_iat[1];

int get_key(void) { return key ^ 0x55; }
