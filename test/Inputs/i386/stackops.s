// i386 instructions completed by the i386 semantics patch, exercised so
// kraftwerk-difftest can check each against Unicorn:
//   - rep stosb (32-bit string op), zeroing a stack buffer
//   - pushfd / popfd, saving flags across a flag-clobbering add
//   - leave (32-bit: mov esp, ebp; pop ebp)
        .intel_syntax noprefix
        .text
        .globl probe
probe:                              // int probe(int a, int b)  [cdecl]
        push    ebp
        mov     ebp, esp
        sub     esp, 16
        // zero a 16-byte stack buffer with a 32-bit rep stosb
        lea     edi, [ebp-16]
        xor     eax, eax
        mov     ecx, 16
        rep     stosb
        // eax = a - b, keep its flags across a clobbering add via pushfd/popfd
        mov     eax, [ebp+8]
        mov     edx, [ebp+12]
        sub     eax, edx
        pushfd
        add     eax, 100            // clobbers the flags
        popfd                       // restore the flags of `sub`
        // read a byte back from the zeroed buffer (0) and fold it in
        movzx   ecx, byte ptr [ebp-16]
        add     eax, ecx
        jl      .less               // uses the restored sign/overflow flags
        add     eax, 1
        jmp     .done
.less:
        add     eax, 2
.done:
        leave                       // mov esp, ebp ; pop ebp
        ret
