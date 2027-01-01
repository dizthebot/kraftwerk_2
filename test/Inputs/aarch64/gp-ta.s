// A synthetic GlobalPlatform / QSEE-style trusted application. The real entry
// handlers are reached only through the framework's indirect dispatch (their
// addresses are stored into an ops table and called through it), so plain
// discovery from the entry point does not land on them. They are recognised
// by the shape of their body: the paramTypes word split into 4-bit fields and
// the TEE_Param[4] array walked at a 16-byte stride; the invoke handler also
// switches on the commandID. No GP names are present (the image is stripped).
        .text
        .globl _start
_start:                                 // 0x210000
        bl      init_fw
        bl      fw_dispatch
        bl      many_callers
        ret

        .balign 256
init_fw:                                // 0x210100: publish the handlers
        adrp    x2, ops
        add     x2, x2, :lo12:ops
        adrp    x0, ta_invoke
        add     x0, x0, :lo12:ta_invoke
        str     x0, [x2]
        adrp    x0, ta_open
        add     x0, x0, :lo12:ta_open
        str     x0, [x2, #8]
        ret

        .balign 256
fw_dispatch:                            // 0x210200: the framework dispatcher
        stp     x29, x30, [sp, #-16]!
        bl      ta_create
        adrp    x0, ops
        add     x0, x0, :lo12:ops
        ldr     x9, [x0]
        blr     x9                      // -> ta_invoke (indirect)
        adrp    x0, ops
        add     x0, x0, :lo12:ops
        ldr     x9, [x0, #8]
        blr     x9                      // -> ta_open (indirect)
        bl      ta_close
        ldp     x29, x30, [sp], #16
        ret

        .balign 256
ta_invoke:                              // 0x210300: TA_InvokeCommandEntryPoint
        // x0=ctx, w1=commandID, w2=paramTypes, x3=params
        ubfx    w8, w2, #0, #4          // params[0] type
        ubfx    w9, w2, #4, #4          // params[1] type
        ubfx    w10, w2, #8, #4         // params[2] type
        ldr     x11, [x3]               // params[0].buffer
        ldr     w12, [x3, #8]           // params[0].size
        ldr     x13, [x3, #16]          // params[1].buffer
        cmp     w1, #1
        b.eq    1f
        cmp     w1, #2
        b.eq    2f
        mov     w0, #0
        ret
1:      add     w12, w12, w8            // params[0].size + a type nibble
        str     w12, [x11]              // *(params[0].buffer) = ...
        mov     w0, #0
        ret
2:      str     x11, [x13]              // *(params[1].buffer) = params[0].buffer
        mov     w0, w9
        ret

        .balign 256
ta_open:                                // 0x210400: TA_OpenSessionEntryPoint
        // w0=paramTypes, x1=params, x2=&sessionCtx
        ubfx    w8, w0, #0, #4
        ubfx    w9, w0, #4, #4
        ldr     x10, [x1]
        ldr     w11, [x1, #8]
        ldr     x12, [x1, #16]
        add     w0, w11, w8             // use size + type so the reads survive
        str     x10, [x2]               // publish a session context
        ret

        .balign 256
ta_create:                              // 0x210500: TA_CreateEntryPoint
        mov     w0, #0
        ret

        .balign 256
ta_close:                               // 0x210600: TA_CloseSessionEntryPoint
        ret

        .balign 256
worker_a:                               // 0x210700
        mov     w0, #0xa
        ret

        .balign 256
worker_b:                               // 0x210800
        mov     w0, #0xb
        ret

// A shared, widely-called block-move helper. Its body apes the open-session
// idiom -- x0 carries a low-nibble mask, x1 is walked at a 16-byte stride --
// so the body scorer alone would mistake it for TA_OpenSessionEntryPoint. But
// it has nine distinct callers, which a real GP entry (reached through the
// framework's indirect dispatch) never does, so the caller-count gate must
// drop it. This is the real-world false positive: an unrolled memmove.
        .balign 256
blockmove:                              // 0x210900: dst=x0, src=x1, len=x2
        and     x8, x0, #0xfffffff0     // alignment arithmetic, not a nibble
        and     x9, x0, #0xf            // low field -> looks like a type nibble
        ldr     x10, [x1]               // src+0   (param field 0)
        ldr     x11, [x1, #16]          // src+16  (16-byte stride)
        add     x12, x10, x11
        str     x12, [x1, #32]          // a third param-based field
        ret

        .balign 256
many_callers:                           // 0x210a00: fan-out to nine callers
        stp     x29, x30, [sp, #-16]!
        bl      caller0
        bl      caller1
        bl      caller2
        bl      caller3
        bl      caller4
        bl      caller5
        bl      caller6
        bl      caller7
        bl      caller8
        ldp     x29, x30, [sp], #16
        ret

        .balign 64
caller0:
        bl      blockmove
        ret
        .balign 64
caller1:
        bl      blockmove
        ret
        .balign 64
caller2:
        bl      blockmove
        ret
        .balign 64
caller3:
        bl      blockmove
        ret
        .balign 64
caller4:
        bl      blockmove
        ret
        .balign 64
caller5:
        bl      blockmove
        ret
        .balign 64
caller6:
        bl      blockmove
        ret
        .balign 64
caller7:
        bl      blockmove
        ret
        .balign 64
caller8:
        bl      blockmove
        ret

        .bss
        .balign 8
ops:    .zero   64
