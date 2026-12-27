# Eight samples of a 16 MiB buffer, optionally changing one byte per visit.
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
    .ifdef CHANGE_FIRST
    movb %cl, (%rdi)
    .endif
    .ifdef CHANGE_LAST
    movb %cl, 0xffffff(%rdi)
    .endif
    dec %ecx
    jnz test_marker
    mov $60, %eax
    xor %edi,%edi
    syscall
.bss
.balign 4096
big:
    .zero 16777216
