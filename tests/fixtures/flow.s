.global _start
.text
_start:
    mov $buffer,%edi
    mov $1,%ecx
    call finish
    call test_marker
    movb $0x42,(%rdi)
    mov $2,%ecx
    call test_marker
    xor %edi,%edi
    xor %ecx,%ecx
    call finish
    call finish
    call finish
    mov $60,%eax
    xor %edi,%edi
    syscall
test_marker:
    nop
    xchg %bx,%bx
    ret
finish:
    nop
finish_return:
    ret
.data
buffer:
    .ascii "AB"
