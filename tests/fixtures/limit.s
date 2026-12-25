# Exhaust the pending frame budget, then prove a fresh call still pairs.
.global _start
.text
_start:
    mov $16385,%ecx
again:
    call test_marker
    dec %ecx
    jnz again
    call finish
    mov $77,%ecx
    call test_marker
    call finish
    mov $60,%eax
    xor %edi,%edi
    syscall
test_marker:
    nop
    ret
finish:
    nop
    ret
