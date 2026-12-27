# Public instruction motifs only. No inputs, cryptographic outputs or data
# buffers. Labels give tests independent ground truth for each address.
.global _start
.text
_start:
    mov $7,%esi
.type test_marker,@function
test_marker:
    add %ebx,%eax
    xor %eax,%edx
    rol $16,%edx
    add %edx,%ecx
    xor %ecx,%ebx
    ror $20,%ebx
    add %ebx,%eax
    xor %eax,%edx
    rol $8,%edx
    add %edx,%ecx
    xor %ecx,%ebx
chacha_end:
    rol $7,%ebx
    dec %esi
    jnz test_marker
.size test_marker,.-test_marker
.type partial,@function
partial:
    add %ebx,%eax
    xor %eax,%edx
    rol $16,%edx
    add %edx,%ecx
    xor %ecx,%ebx
partial_end:
    rol $12,%ebx
    jmp blake
.size partial,.-partial
.type blake,@function
blake:
    add %ebx,%eax
    add %edi,%eax
    xor %eax,%edx
    ror $16,%edx
    add %edx,%ecx
    xor %ecx,%ebx
    ror $12,%ebx
    add %ebx,%eax
    add %esi,%eax
    xor %eax,%edx
    ror $8,%edx
    add %edx,%ecx
    xor %ecx,%ebx
blake_end:
    ror $7,%ebx
    jmp salsa
.size blake,.-blake
.type salsa,@function
salsa:
    lea (%eax,%edx),%esi
    rol $7,%esi
    xor %esi,%ebx
    lea (%eax,%ebx),%esi
    rol $9,%esi
    xor %esi,%ecx
    lea (%ecx,%ebx),%esi
    rol $13,%esi
    xor %esi,%edx
    lea (%edx,%ecx),%esi
    rol $18,%esi
salsa_end:
    xor %esi,%eax
    jmp sha
.size salsa,.-salsa
.type sha,@function
sha:
    mov %ebx,%eax
    mov %ebx,%ecx
    ror $2,%eax
    ror $13,%ecx
    xor %ecx,%eax
    ror $9,%ecx
sha_end:
    xor %ecx,%eax
    jmp hardware
.size sha,.-sha
.type hardware,@function
hardware:
    pxor %xmm1,%xmm1
aes:
    aesenc %xmm1,%xmm0
aes_last:
    aesenclast %xmm1,%xmm0
sha1:
    sha1msg1 %xmm1,%xmm0
sha256:
    sha256rnds2 %xmm1,%xmm0
clmul:
    pclmulqdq $0x11,%xmm1,%xmm0
    jmp simd
.size hardware,.-hardware
.type simd,@function
simd:
    paddd %xmm1,%xmm0
    pxor %xmm0,%xmm3
    pshufhw $0xb1,%xmm3,%xmm3
    pshuflw $0xb1,%xmm3,%xmm3
    paddd %xmm3,%xmm2
    pxor %xmm2,%xmm1
    movaps %xmm1,%xmm4
    pslld $12,%xmm1
    psrld $20,%xmm4
    por %xmm4,%xmm1
    paddd %xmm1,%xmm0
    pxor %xmm0,%xmm3
    movaps %xmm3,%xmm4
    pslld $8,%xmm3
    psrld $24,%xmm4
    por %xmm4,%xmm3
    paddd %xmm3,%xmm2
    pxor %xmm2,%xmm1
    movaps %xmm1,%xmm4
    pslld $7,%xmm1
    psrld $25,%xmm4
simd_end:
    por %xmm4,%xmm1
    jmp negative
.size simd,.-simd
negative:
    # Immediate bytes look like an opcode. Rotations use unrelated inputs.
    mov $0xdc380f66,%eax
    xor %ebx,%ebx
    rol $16,%edx
    add %edi,%ecx
    xor %esi,%ebx
    rol $12,%ebx
    add %ecx,%eax
    xor %ebx,%edx
    rol $8,%edx
    add %esi,%ecx
    xor %eax,%ebx
    rol $7,%ebx
    ror $2,%eax
    ror $13,%ecx
    xor %ecx,%eax
    ror $22,%edx
    xor %edx,%eax
    crc32 %eax,%edx
    jmp done
unreached:
    aesdec %xmm0,%xmm1
done:
.ifdef WIDE
    xor %edi,%edi
    mov $60,%eax
    syscall
.else
    xor %ebx,%ebx
    mov $1,%eax
    int $0x80
.endif
