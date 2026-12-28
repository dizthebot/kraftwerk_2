// A small call tree for grep_ir: root -> mid -> leaf, with a marker constant
// (172) only in leaf, so a content grep from the root must follow callees.
__attribute__((noinline)) int leaf(int x) { return x + 172; }
__attribute__((noinline)) int mid(int x) { return leaf(x) * 2; }
__attribute__((noinline)) int root(int x) { return mid(x) + leaf(x); }
int _start(void) { return root(1); }
