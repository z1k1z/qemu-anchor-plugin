# Emit a ready byte, then run one translation block per byte read on stdin.
# This lets the test toggle an anchor after its TB has already been cached.
.global _start
.text
_start:
    jmp ready
read_one:
    xor %eax,%eax
    xor %edi,%edi
    mov $byte_in,%esi
    mov $1,%edx
    syscall
    cmp $1,%rax
    jne finish
    mov $payload,%edi
test_marker:
    nop
    xchg %bx,%bx
    movb (%rdi),%al
    movb %al,(%rdi)
ready:
    mov $1,%eax
    mov $1,%edi
    mov $payload,%esi
    mov $1,%edx
    syscall
    jmp read_one
finish:
    mov $60,%eax
    xor %edi,%edi
    syscall
.data
payload:
    .ascii "QEMU_ANCHOR_DEMO"
byte_in:
    .byte 0
