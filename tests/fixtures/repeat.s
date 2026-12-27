# A large, unaligned capture. An equal prefix can be followed by a single
# changed byte, a missing tail, a hole in the middle or a total read failure.
.global _start
.text
_start:
    mov $buffer+37, %ebx
    movb $0x31, (%rbx)
    call test_marker
    call test_marker
    movb $0x5a, 0x300010(%rbx)
    call test_marker
    mov $buffer+0x300000, %edi
    mov $4096, %esi
    call drop
    call test_marker
    call test_marker
    mov $buffer+0x200000, %edi
    mov $4096, %esi
    call drop
    movb $0x43, 0x280000(%rbx)
    call test_marker
    movb $0x44, (%rbx)
    call test_marker
    mov $buffer, %edi
    mov $0x301000, %esi
    call drop
    call test_marker
    xor %edi, %edi
done:
    mov $60, %eax
    syscall
drop:
    mov $11, %eax
    syscall
    test %rax, %rax
    je 1f
    mov $2, %edi
    jmp done
1:  ret
test_marker:
    nop
    xchg %bx,%bx
    ret
.bss
.balign 4096
buffer:
    .zero 0x301000
