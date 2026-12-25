# Change page permissions, then execute the same basic block again.
.global _start
.text
_start:
    call test_marker
    mov $10, %eax
    mov $test_marker, %edi
    mov $4096,%esi
    mov $1,%edx
    syscall
    test %rax,%rax
    jnz fail
    mov $10,%eax
    mov $5,%edx
    syscall
    test %rax,%rax
    jnz fail
    call test_marker
    xor %edi,%edi
    jmp done
fail:
    mov $2,%edi
done:
    mov $60,%eax
    syscall
.balign 4096
test_marker:
    nop
    xchg %bx,%bx
    ret
