# Run the marker eleven times with AL = 1, AH = 2 and a known 16-byte payload.
.global _start
.text
_start:
    mov $0x201, %eax
    mov $11, %ecx
    mov $payload, %edi
test_marker:
    nop
    xchg %bx,%bx
    decl %ecx
    jnz test_marker
    mov $1, %eax
    xor %ebx,%ebx
    int $0x80
.section .data
.balign 4096
payload:
    .ascii "QEMU_ANCHOR_DEMO"
    .zero 4080
