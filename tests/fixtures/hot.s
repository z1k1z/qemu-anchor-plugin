# The loop always enters the same TB, even on its first iteration. The last
# three visits after an integral number of strides exercise tail accounting.
.global _start
.text
_start:
    mov $buffer, %edi
    mov $0x201, %eax
    .ifdef LONG_RUN
    mov $30000003, %ecx
    .else
    mov $1000003, %ecx
    .endif
    jmp test_marker
test_marker:
    nop
    xchg %bx,%bx
    mov %ecx, 64(%rdi)
    dec %ecx
    jnz test_marker
    mov $60, %eax
    xor %edi, %edi
    syscall
.bss
.balign 4096
buffer:
    .zero 4096
