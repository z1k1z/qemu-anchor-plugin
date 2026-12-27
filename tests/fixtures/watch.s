# The first two stores cancel out. Subsequent 4-byte accesses overlap
# just the left or the right edge of [buffer + 3, buffer + 7).
.global _start
.text
_start:
    mov $buffer,%edi
    xor %ecx,%ecx
test_marker:
    nop
    xchg %bx,%bx
.ifdef CROSS_PAGE
    # Exercise page bucket 63 followed by bucket 0, plus an alias in
    # bucket 0 which is 64 pages away from the actual watched address.
    movdqu buffer(%rip),%xmm0
    movdqu %xmm0,edge-15(%rip)
    movdqu %xmm0,edge-3(%rip)
    movb $0x77,edge-0x40000(%rip)
    movb $0x88,edge+0x1000(%rip)
    jmp done
.endif
    test %ecx,%ecx
    jnz done
store1:
    movb $0x42,3(%edi)
store2:
    movb $3,3(%edi)
    movl 1(%edi),%edx
    movl $0x44332211,1(%edi)
    movl $0x88776655,5(%edi)
    movl 3(%edi),%eax
    movl $0x12345678,7(%edi)
    inc %ecx
    jmp test_marker
done:
.ifdef WIDE
    mov $60,%eax
    xor %edi,%edi
    syscall
.else
    mov $1,%eax
    xor %ebx,%ebx
    int $0x80
.endif
.data
.balign 16
buffer:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
.ifdef CROSS_PAGE
.bss
.balign 0x40000
    .zero 0x40000
edge:
    .zero 0x2000
.endif
