# The contents stay zero while an entire page disappears between captures.
# Read once more with the same hole to distinguish a duplicate from its file.
.global _start
.text
_start:
    xor %r8d,%r8d
again:
    mov $buffer,%edi
test_marker:
    nop
    xchg %bx,%bx
    inc %r8d
    cmp $3,%r8d
    je done
    cmp $2,%r8d
    je again
    mov $11,%eax
    mov $buffer+4096,%edi
    mov $4096,%esi
    syscall
    jmp again
done:
    mov $60,%eax
    xor %edi,%edi
    syscall
.data
.balign 4096
buffer:
    .zero 8192
