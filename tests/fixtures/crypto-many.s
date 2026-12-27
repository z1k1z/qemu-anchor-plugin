# Exercise collisions in the per-vCPU cache, then exhaust the batching
# pool. Every site is reached twice, including the direct-callback tail.
.global _start
.text
_start:
    mov $2,%ecx
    pxor %xmm0,%xmm0
test_marker:
    .rept 4352
    aesenc %xmm0,%xmm1
    .endr
    dec %ecx
    jnz test_marker
    xor %edi,%edi
    mov $60,%eax
    syscall
