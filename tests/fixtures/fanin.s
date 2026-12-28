# Sixteen different prefixes reach the same final block. Only the even
# paths preserve the data flow. The other variant exercises colliding PCs.
# Both run long enough to wrap the recent-PC clock.
.global _start
.text
_start:
    .ifdef COLLISION
    mov $32771,%esi
    call test_marker
    .else
    mov $4096,%esi
test_marker:
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    call prefix\i
    .endr
    dec %esi
    jnz test_marker
    .endif
    .ifdef WIDE
    mov $60,%eax
    xor %edi,%edi
    syscall
    .else
    mov $1,%eax
    xor %ebx,%ebx
    int $0x80
    .endif

    .ifdef COLLISION
    # The low byte of pc ^ (pc >> 8) is the same at both loop blocks.
    .balign 4096
test_marker:
    rol $3,%eax
    nop
    jmp other
    .org test_marker+257
other:
    rol $5,%edx
    dec %esi
    jnz test_marker
    ret
    .else
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
prefix\i:
    add %ebx,%eax
    xor %eax,%edx
    rol $16,%edx
    .if \i & 1
    mov $0,%edx
    .endif
    jmp common
    .endr
common:
    add %edx,%ecx
    xor %ecx,%ebx
    rol $12,%ebx
    add %ebx,%eax
    xor %eax,%edx
    rol $8,%edx
    add %edx,%ecx
    xor %ecx,%ebx
test_last:
    rol $7,%ebx
    ret
    .endif
