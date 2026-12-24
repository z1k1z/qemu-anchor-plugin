# A sparse 512 MiB range. Leave readable data on both ends of a 17 MiB
# gap, as well as seventeen isolated holes for metadata truncation.
.global _start
.text
_start:
    mov $buffer, %edi
    movb $0x51, (%rdi)
    movb $0x5a, 0x1fffffff(%rdi)
    add $4096,%edi
    mov $17,%ebx
unmap:
    mov $11,%eax
    mov $4096,%esi
    syscall
    test %rax,%rax
    jne fail
    add $8192,%edi
    dec %ebx
    jnz unmap
    mov $buffer+0x100000,%edi
    mov $0x1100000,%esi
    mov $11,%eax
    syscall
    test %rax,%rax
    jne fail
    mov $buffer,%edi
    movb $0x4d,0x1200000(%rdi)
test_marker:
    nop
    xchg %bx,%bx
    xor %edi,%edi
    jmp done
fail:
    mov $2,%edi
done:
    mov $60,%eax
    syscall
.bss
.balign 4096
buffer:
    .zero 0x20000000
