# Last instruction of the page jumps back into the same page. Its suffix
# is deliberately unmapped. A short signature still matches the jump.
.global _start
.text
_start:
    # Some linkers put .note.gnu.property on the page after .text.
    mov $11, %eax
    mov $test_marker+2, %edi
    mov $4096, %esi
    syscall
    mov $done, %eax
    jmp test_marker
done:
    mov $60, %eax
    xor %edi,%edi
    syscall
.org 4094
test_marker:
    jmp *%rax
