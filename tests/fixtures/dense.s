# Four full pagesets, one changed byte per four bytes. Enough differences
# to measure exact counting independently of the 64-range JSON preview.
.global _start
.text
_start:
    mov $4, %edx
fill:
    mov %edx, %eax
    mov $buffer, %edi
    mov $1048576, %ecx
    rep stosl
    mov $buffer, %edi
test_marker:
    nop
    xchg %bx,%bx
    dec %edx
    jnz fill
    mov $60, %eax
    xor %edi, %edi
    syscall
.bss
.balign 4096
buffer:
    .zero 4194304
