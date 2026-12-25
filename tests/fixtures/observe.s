# A readable first page, an unmapped page, then readable pages. Re-map
# the hole after the first hit and write to it twice. The second hit
# rejects the replacement range and must retire the original watch.
.global _start
.text
_start:
    mov $11,%eax
    mov $buffer+4096,%edi
    mov $4096,%esi
    syscall
    test %rax,%rax
    jnz fail
    mov $buffer,%edi
    mov $131072,%ecx
    call test_marker
    movdqu letters(%rip),%xmm0
    movdqu %xmm0,(%rdi)
    movw $0x1213,17(%rdi)
    movabs $0x1122334455667788,%rax
    mov %rax,8192(%rdi)
    mov $9,%eax
    mov $buffer+4096,%edi
    mov $4096,%esi
    mov $3,%edx
    mov $0x32,%r10d
    mov $-1,%r8
    xor %r9d,%r9d
    syscall
    cmp %rdi,%rax
    jne fail
    movb $0x11,1(%rdi)
    movb $0x22,1(%rdi)
    mov $buffer,%edi
    xor %ecx,%ecx
    call test_marker
    movb $0x33,(%rdi)
    xor %edi,%edi
    jmp done
fail:
    mov $2,%edi
done:
    mov $60,%eax
    syscall
test_marker:
    nop
    xchg %bx,%bx
    ret
.data
letters:
    .ascii "0123456789abcdef"
.balign 4096
buffer:
    .fill 131072,1,65
