# The RET is the last byte of a code page. The next page becomes writable
# and can change without invalidating the translated instruction.
.global _start
.text
_start:
    mov $10, %eax
    mov $suffix, %edi
    mov $4096, %esi
    mov $3, %edx
    syscall
    mov $1, %ecx
    call test_marker
    movb $0x7b, suffix+1
    inc %ecx
    call test_marker
    inc %ecx
    call test_marker
    movb $0x11, suffix+1
    inc %ecx
    call test_marker
    movb $0x7b, suffix+1
    inc %ecx
    call test_marker
    mov $11, %eax
    mov $suffix, %edi
    mov $4096, %esi
    syscall
    mov $6, %ecx
    call test_marker
    mov $60, %eax
    xor %edi, %edi
    syscall
.org 4095
test_marker:
    ret
suffix:
    .byte 0x23, 0x11
