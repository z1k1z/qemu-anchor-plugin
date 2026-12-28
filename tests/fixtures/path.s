# One register-only motif spread across a taken conditional jump, an
# untaken branch and a direct jump. Negative variants have the same suffix.
.global _start
.text
    .ifdef WINPE
    .seh_proc _start
    .endif
_start:
    .ifdef WINPE
    push %rbx
    .seh_pushreg %rbx
    push %rsi
    .seh_pushreg %rsi
    .seh_endprologue
    .endif
    mov $4,%esi
test_marker:
    add %ebx,%eax
    xor %eax,%edx
    rol $16,%edx
    .ifdef FULL_PATH
    .rept 239
    nop
    .endr
    .endif
    .ifdef ASYMMETRIC
    .rept 50
    nop
    .endr
    .endif
    test %esi,%esi
    jnz second
    ud2
second:
    add %edx,%ecx
    xor %ecx,%ebx
    rol $12,%ebx
    test %esi,%esi
    jz bad
third:
    add %ebx,%eax
    xor %eax,%edx
    rol $8,%edx
    .ifdef CLOBBER
    mov $0,%edx
    .endif
    .ifdef INDIRECT
    mov $fourth,%edi
    .ifdef WIDE
    jmp *%rdi
    .else
    jmp *%edi
    .endif
    .else
    .ifdef SUBROUTINE
    call fourth
    jmp finish
    .else
    jmp fourth
    .endif
    .endif
bad:
    ud2
fourth:
    add %edx,%ecx
    xor %ecx,%ebx
test_last:
    rol $7,%ebx
    .ifdef ASYMMETRIC
    .rept 70
    nop
    .endr
    .endif
    .ifdef SUBROUTINE
    ret
    .endif
    dec %esi
    jnz test_marker
finish:
    .ifdef WINPE
    pop %rsi
    pop %rbx
    xor %eax,%eax
    ret
    .seh_endproc
    .else
    .ifdef WIDE
    mov $60,%eax
    xor %edi,%edi
    syscall
    .else
    mov $1,%eax
    xor %ebx,%ebx
    int $0x80
    .endif
    .endif
