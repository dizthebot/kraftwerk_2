// A br-table dispatch whose cases are `bti j` landing pads, as in a compiled
// C switch. `disassemble before` at a landing pad (a br-table case target)
// must back up past the preceding case's terminator and the dispatch's
// `br` and fill the requested context, not return nothing.
        .text
        .globl disp
disp:
        bti     c
        adr     x9, case0           // table base
        ldrb    w10, [x8, x25]
        add     x9, x9, x10, lsl #2
        br      x9                  // indirect dispatch (a terminator)
case0:
        bti     j
        mov     w0, #0
        b       done
case1:
        bti     j
        mov     w0, #1
        b       done
case2:
        bti     j
        mov     w0, #2
        b       done
done:
        ret
