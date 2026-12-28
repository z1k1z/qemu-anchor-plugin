# Cross the linux-user inline counter limit, then visit both sides again.
.global _start, test_marker, repeat, finish
.text
_start:
    mov $2,%ecx
    jmp test_marker
test_marker:
    .rept 65544
    .byte 0xeb,0              # short direct jump to the next instruction
    .endr
repeat:
    dec %ecx
    jnz test_marker
finish:
    mov $60,%eax
    xor %edi,%edi
    syscall
