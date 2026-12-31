// Functions named like libc routines so the type library knows their
// prototypes: oss_identify should name them and apply typed signatures.
typedef unsigned long size_t;

__attribute__((noinline)) size_t strnlen(const char *s, size_t max) {
    size_t i = 0;
    while (i < max && s[i] != 0)
        i++;
    return i;
}

__attribute__((noinline)) size_t strcspn(const char *s, const char *reject) {
    size_t i = 0;
    for (; s[i]; i++)
        for (const char *r = reject; *r; r++)
            if (s[i] == *r)
                return i;
    return i;
}

void _start(void) {
    char b[8] = "abc";
    volatile size_t x = strnlen(b, 8) + strcspn(b, "x");
    (void)x;
    for (;;) {}
}
