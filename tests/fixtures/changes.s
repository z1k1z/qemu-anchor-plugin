# Exercise A -> B -> B -> A -> C -> D with separated changes, adjacent
# changes, a short final page and a truncated byte-range preview.
.global _start
.text
_start:
    mov $buffer, %edi
    xor %ecx, %ecx
test_marker:
    nop
    xchg %bx,%bx
    inc %ecx
    cmp $1, %ecx
    je set_b
    cmp $2, %ecx
    je test_marker
    cmp $3, %ecx
    je set_a
    cmp $4, %ecx
    je set_c
    cmp $5, %ecx
    je set_d
    mov $60, %eax
    xor %edi,%edi
    syscall
set_b:
    movb $0x42, 4099(%rdi)
    movb $0x43, 12290(%rdi)
    jmp test_marker
set_a:
    movb $0x41, 4099(%rdi)
    movb $0x41, 12290(%rdi)
    jmp test_marker
set_c:
    movb $0x44, 4095(%rdi)
    movb $0x45, 4096(%rdi)
    jmp test_marker
set_d:
    xor %eax, %eax
1:
    movb $0x46, (%rdi,%rax,2)
    inc %eax
    cmp $70, %eax
    jb 1b
    jmp test_marker
.data
.balign 4096
buffer:
    .fill 12305, 1, 0x41
