# A deterministic branch graph. One block is entered four times from two
# different paths. The loop includes an excursion outside the test range.
.global _start, test_marker
.text
.type _start,@function
_start:
.ifdef LONG_RUN
    mov $500000,%ecx
.else
    mov $4,%ecx
.endif
    jmp test_marker
.size _start,.-_start
.type test_marker,@function
test_marker:
    test $1,%ecx
    jz even_tag
.size test_marker,.-test_marker
.type odd_tag,@function
odd_tag:
    add $1,%edx
    jmp merge
.size odd_tag,.-odd_tag
.type even_tag,@function
even_tag:
    add $2,%edx
    jmp merge
.size even_tag,.-even_tag
.type merge,@function
merge:
    dec %ecx
    jnz test_marker
.size merge,.-merge
.type finish,@function
finish:
.ifdef WIDE
    mov $60,%eax
    xor %edi,%edi
    syscall
.else
    xor %ebx,%ebx
    mov $1,%eax
    int $0x80
.endif
.size finish,.-finish
