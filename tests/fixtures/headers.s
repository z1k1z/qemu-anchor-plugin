# A truncated DOS header and a series of malformed in-memory PE headers.
# Only the final image has both a valid optional header and a usable size.
.global _start
.text
_start:
    xor %edi,%edi
    call test_marker
    mov $image,%edi
    movw $0x5a4d,(%rdi)
    movl $0x10,0x3c(%rdi)
    call test_marker
    movl $0x100001,0x3c(%rdi)
    call test_marker
    movl $0x80,0x3c(%rdi)
    call test_marker
    movl $0x4550,0x80(%rdi)
    call test_marker
    movw $0x20b,0x98(%rdi)
    call test_marker
    movl $0x20000001,0xd0(%rdi)
    call test_marker
    movl $4096,0xd0(%rdi)
    call test_marker
    mov $60,%eax
    xor %edi,%edi
    syscall
test_marker:
    nop
    xchg %bx,%bx
    ret
.bss
.balign 4096
image:
    .zero 4096
