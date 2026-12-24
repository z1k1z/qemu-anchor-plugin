# Eight consecutive samples of the same, already initialized 16 MiB buffer.
.global _start
.text
_start:
    mov $big, %edi
    mov $0x11223344, %eax
    mov $4194304, %ecx
    rep stosl
    mov $big, %edi
    mov $8, %ecx
test_marker:
    nop
    xchg %bx,%bx
    dec %ecx
    jnz test_marker
    mov $60, %eax
    xor %edi,%edi
    syscall
.bss
.balign 4096
big:
    .zero 16777216
