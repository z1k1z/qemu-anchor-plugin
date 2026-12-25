# A real two-frame call chain followed by a cycle and a bad pointer.
.global _start
.text
.macro begin_frame
.ifdef WIDE
    push %rbp
    mov %rsp,%rbp
.else
    push %ebp
    mov %esp,%ebp
.endif
.endm
_start:
    xor %ebp,%ebp
    call outer
main_return:
    hlt
outer:
    begin_frame
    call inner
outer_return:
    hlt
inner:
    begin_frame
test_marker:
    nop
    xchg %bx,%bx
.ifdef WIDE
    mov %rbp,(%rbp)
.else
    mov %ebp,(%ebp)
.endif
cycle:
    nop
    mov $1,%ebp
bad:
    nop
.ifdef WIDE
    movabs $0xfffffffffffffff0,%rbp
.else
    mov $0xfffffff8,%ebp
.endif
unreadable:
    nop
    xor %edi,%edi
.ifdef WIDE
    mov $60,%eax
    syscall
.else
    mov $1,%eax
    xor %ebx,%ebx
    int $0x80
.endif
