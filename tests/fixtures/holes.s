# Unmap the middle page of a three-page region before the anchor fires.
.global _start
.text
_start:
    mov $11, %eax
    mov $gap, %edi
    mov $4096, %esi
    syscall
    mov $payload, %edi
    mov $gap, %esi
    mov $aftergap, %edx
test_marker:
    nop
    xchg %bx,%bx
    mov $60, %eax
    xor %edi,%edi
    syscall
.section .data
.balign 4096
payload:
    .fill 4096, 1, 0x41
gap:
    .fill 4096, 1, 0x42
aftergap:
    .fill 4096, 1, 0x43
