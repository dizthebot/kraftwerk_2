// Six instructions at known addresses, for the region-lift test. A region
// lift of [f, f+0x10) covers the first four `add`s and stubs the rest; the
// full lift covers all six.
        .text
        .globl f
f:
        add     x0, x0, #1      // 0x200000
        add     x0, x0, #1      // 0x200004
        add     x0, x0, #1      // 0x200008
        add     x0, x0, #1      // 0x20000c
        add     x0, x0, #2      // 0x200010  (outside the region below)
        ret                     // 0x200014
