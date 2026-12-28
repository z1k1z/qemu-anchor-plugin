/* Parser/matcher tests independent of the host and guest CPU extensions. */
#include <stdbool.h>
#include <stdint.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <glib.h>
#include "../crypto_match.h"

typedef struct {
    unsigned count;
    const char *id;
    CryptoLevel level;
} Expected;

static void collect(const CryptoMatch *m, void *data)
{
    Expected *expected = data;
    g_assert_nonnull(expected->id);
    g_assert_cmpstr(m->id, ==, expected->id);
    g_assert_cmpint(m->level, ==, expected->level);
    g_assert_nonnull(crypto_levels[m->level]);
    g_assert_nonnull(m->reason);
    g_assert_nonnull(m->algorithm);
    g_assert_cmpuint(m->count, >, 0);
    for (unsigned i = 1; i < m->count; i++)
        g_assert_cmpuint(m->evidence[i-1]->pc, <, m->evidence[i]->pc);
    expected->count++;
}

static void check_mode(const char *code, const char *id, CryptoLevel level, CryptoLevel minimum, bool spills)
{
    g_auto(GStrv) lines = g_strsplit(code, ";", -1);
    size_t n = g_strv_length(lines);
    Expected e = {0, id, level};
    g_autofree CryptoInsn *ops = g_new0(CryptoInsn, n);
    for (size_t i = 0; i < n; i++) {
        ops[i].pc = 0x401000 + 4*i;
        ops[i].text = lines[i];
    }
    crypto_software(ops, n, minimum, spills, collect, &e);
    if (id && !e.count) g_printerr("No match for %s in %.180s\n", id, code);
    g_assert_cmpuint(e.count, ==, id ? 1 : 0);
}

static void check_at(const char *code, const char *id, CryptoLevel level, CryptoLevel minimum)
{
    check_mode(code, id, level, minimum, false);
    check_mode(code, id, level, minimum, true);
}

static void check_reload_labels(void)
{
    CryptoInsn ops[] = {
        { .text = "movl %eax,-4(%rbp)" }, { .text = "movl -4(%rbp),%edx" },
        { .text = "movl %edx,%ebx" }, { .text = "addl %eax,%ecx" },
        { .text = "xorl %ebx,%ecx" }, { .text = "leal (%edx,%ecx),%ecx" },
        { .text = "movl %eax,%edx" }, { .text = "roll $8,%edx" },
        { .text = "cpuid" }, { .text = "addl %ebx,%eax" }
    };
    CryptoInsn *regs[CRYPTO_REGISTERS + CRYPTO_SPILLS] = {0};
    CryptoFrame frame = {0};
    for (unsigned i = 0; i < G_N_ELEMENTS(ops); i++) crypto_decode(&ops[i], regs, &frame);
    g_assert_false(ops[3].stack_flow);
    g_assert_true(ops[4].stack_flow);
    g_assert_true(ops[5].stack_flow);
    g_assert_false(ops[7].stack_flow);
    g_assert_false(ops[9].stack_flow);
}

static void spill_tests(void)
{
    const char *before =
        "movl %eax,-4(%rbp);movl %ebx,-8(%rbp);movl %ecx,-12(%rbp);movl %edx,-16(%rbp);"
        "movl -8(%rbp),%eax;addl %eax,-4(%rbp);movl -4(%rbp),%eax;xorl %eax,-16(%rbp);"
        "roll $16,-16(%rbp);movl -16(%rbp),%eax;addl %eax,-12(%rbp);movl -12(%rbp),%eax;"
        "xorl %eax,-8(%rbp);roll $12,-8(%rbp);";
    const char *after =
        "movl -8(%rbp),%eax;addl %eax,-4(%rbp);movl -4(%rbp),%eax;xorl %eax,-16(%rbp);"
        "roll $8,-16(%rbp);movl -16(%rbp),%eax;addl %eax,-12(%rbp);movl -12(%rbp),%eax;"
        "xorl %eax,-8(%rbp);roll $7,-8(%rbp)";
    g_autofree char *code = g_strconcat(before, after, NULL);
    check_mode(code, "CHACHA.QR32", CRYPTO_STRONG, CRYPTO_STRONG, true);
    check_mode(code, NULL, 0, CRYPTO_STRONG, false);
    const char *clobber[] = { "movl %eax,(%r8)", "movl %eax,-15(%rbp)", "movb %al,-12(%rbp)",
        "movq %rax,-8(%rbp)", "movl %eax,(%rsp)", "pushq %rbx", "addq $8,%rsp", "movq %rsp,%rbp",
        "movl %edi,-8(%rbp,%rsi,4)", "movl %edi,-8(%rbp)", "xchgq %rbp,%rsi", "rep stosb" };
    for (unsigned i = 0; i < G_N_ELEMENTS(clobber); i++) {
        g_autofree char *broken = g_strconcat(before, clobber[i], ";", after, NULL);
        check_mode(broken, NULL, 0, CRYPTO_STRONG, true);
    }
    const char *intel =
        "mov dword ptr [rsp + 0x10],eax;mov dword ptr [rsp + 0x14],ebx;"
        "mov dword ptr [rsp + 0x18],ecx;mov dword ptr [rsp + 0x1c],edx;"
        "add dword ptr [rsp+16],ebx;xor edx,dword ptr [rsp+16];rol edx,16;"
        "add ecx,edx;xor ebx,ecx;rol ebx,12;"
        "add dword ptr [rsp+16],ebx;xor edx,dword ptr [rsp+16];rol edx,8;"
        "add ecx,edx;xor ebx,ecx;rol ebx,7";
    check_mode(intel, "CHACHA.QR32", CRYPTO_STRONG, CRYPTO_STRONG, true);
    check_mode(intel, NULL, 0, CRYPTO_STRONG, false);
}


static void check(const char *code, const char *id, CryptoLevel level)
{
    check_at(code, id, level, CRYPTO_HINT);
}

static void isa_tests(void)
{
    static const struct {
        char *text;
        const char *id;
        uint8_t bytes[8];
        unsigned n;
    } tests[] = {
        { "AESENC xmm1,xmm0", "X86.AESENC", {0x66,0x0f,0x38,0xdc,0xc8}, 5 },
        { "vaesdec %ymm2,%ymm1,%ymm0", "X86.VAESDEC", {0xc4,0xe2,0x75,0xde,0xc2}, 5 },
        { "vsha512rnds2 %xmm1,%ymm2,%ymm0", "X86.VSHA512RNDS2", {0xc4,0xe2,0x6f,0xcb,0xc1}, 5 },
        { "vsm3msg1 %xmm0,%xmm1,%xmm2", "X86.VSM3MSG1", {0xc4,0xe2,0x70,0xda,0xd0}, 5 },
        { "vsm3rnds2 $1,%xmm0,%xmm1,%xmm2", "X86.VSM3RNDS2", {0xc4,0xe3,0x71,0xde,0xd0,1}, 6 },
        { "vsm4rnds4 %xmm0,%xmm1,%xmm2", "X86.VSM4RNDS4", {0xc4,0xe2,0x73,0xda,0xd0}, 5 },
        { "gf2p8mulb %xmm1,%xmm0", "X86.GF2P8MULB", {0x66,0x0f,0x38,0xcf,0xc1}, 5 },
        { "vpclmulhqlqdq %ymm2,%ymm1,%ymm0", "X86.VPCLMULHQLQDQ", {0xc4,0xe3,0x75,0x44,0xc2,1}, 6 }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(tests); i++) {
        CryptoInsn insn = { .text = tests[i].text };
        Expected e = {0, tests[i].id, i < 6 ? CRYPTO_EXACT : CRYPTO_HINT};
        g_assert_cmpuint(crypto_probe(tests[i].bytes, tests[i].n), ==, CHECK_ISA);
        for (size_t j = 0; j < tests[i].n; j++) {
            g_autofree uint8_t *truncated = g_memdup2(tests[i].bytes, j);
            (void)crypto_probe(truncated, j);
        }
        crypto_isa(&insn, CRYPTO_HINT, collect, &e);
        crypto_isa(&insn, CRYPTO_EXACT, collect, &e);
        g_assert_cmpuint(e.count, ==, e.level == CRYPTO_EXACT ? 2 : 1);
    }
    char *bad[] = { NULL, "", "crc32", "mov AESENC, %eax", "sha1rnds4more", "prefix.vaesenc",
                    "call qword ptr [sha256msg1]", "randomsymbolwithanamethatisverylong" };
    Expected e = {0};
    for (size_t i = 0; i < G_N_ELEMENTS(bad); i++) {
        CryptoInsn op = { .text = bad[i] };
        crypto_isa(&op, CRYPTO_HINT, collect, &e);
    }
    static const uint8_t evex[] = {0x62,0xf1,0x75,0x28,0x72,0xc8,0x0c};
    g_assert_cmpuint(crypto_probe(evex, sizeof(evex)), ==, CHECK_ROTATION);
}

static void pattern_tests(void)
{
    /* Uppercase Intel syntax, low/high aliases and register renaming. */
    check("ADD EAX, EBX;XOR EDX, EAX;ROL EDX, 16;ADD ECX, EDX;XOR EBX, ECX;ROR EBX, 20",
          "CHACHA.QR32.PART", CRYPTO_PARTIAL);
    check("addl %r13d,%r8d;xorl %r8d,%r11d;rorxl $16,%r11d,%r14d;"
          "addl %r14d,%r10d;xorl %r10d,%r13d;roll $12,%r13d",
          "CHACHA.QR32.PART", CRYPTO_PARTIAL);
    check("addl %ebx,%eax;xorl %eax,%edx;roll $8,%edx;addl %edx,%ecx;xorl %ecx,%ebx;roll $7,%ebx",
          "CHACHA.QR32.PART", CRYPTO_PARTIAL);
    char *clobber[] = { "movl %edi,%edx", "incb %dl", "xorw %dx,%dx", "movb $2,%dh",
                        "xchgl %edx,%ecx", "mull %esi", "rdtsc", "cpuid" };
    for (size_t i = 0; i < G_N_ELEMENTS(clobber); i++) {
        g_autofree char *code = g_strdup_printf("addl %%ebx,%%eax;xorl %%eax,%%edx;roll $16,%%edx;"
            "%s;addl %%edx,%%ecx;xorl %%ecx,%%ebx;roll $12,%%ebx", clobber[i]);
        check(code, NULL, 0);
    }
    check("add %rbx,%rax;xor %rax,%rdx;rol $16,%rdx;add %rdx,%rcx;xor %rcx,%rbx;rol $12,%rbx", NULL, 0);
    check("add %ebx,%eax;xor %eax,%edx;rol $16,%edx;add %edx,%ecx;xor %ecx,%ebx;rol $11,%ebx", NULL, 0);
    check("add %ebx,%eax;xor %eax,%edx;rol $16,%edx;add %edx,%ecx;xor %ecx,%esi;rol $12,%esi", NULL, 0);
    check("movl %eax,%ecx;movl %eax,%ebx;rorl $7,%ecx;rorl $18,%ebx;shrl $3,%eax;"
          "xorl %ecx,%ebx;xorl %eax,%ebx","SHA2.32.SMALL0",CRYPTO_STRONG);
    check("rorx $28,%rax,%rbx;rorx $34,%rax,%rcx;rorx $39,%rax,%rdx;"
          "xor %rbx,%rcx;xor %rcx,%rdx","SHA2.64.BIG0",CRYPTO_STRONG);
    check("rorx $28,%rax,%rbx;rorx $34,%rax,%rcx;rorx $39,%rdi,%rdx;"
          "xor %rbx,%rcx;xor %rcx,%rdx",NULL,0);
    check("vpaddd %ymm4,%ymm0,%ymm0;vpxor %ymm0,%ymm12,%ymm12;vpshufb %ymm15,%ymm12,%ymm12;"
          "vpaddd %ymm12,%ymm8,%ymm8;vpxor %ymm8,%ymm4,%ymm4;vprold $12,%ymm4,%ymm4;"
          "vpaddd %ymm4,%ymm0,%ymm0;vpxor %ymm0,%ymm12,%ymm12;vpshufb %ymm15,%ymm12,%ymm12;"
          "vpaddd %ymm12,%ymm8,%ymm8;vpxor %ymm8,%ymm4,%ymm4;vprord $25,%ymm4,%ymm4",
          "CHACHA.QR32",CRYPTO_PARTIAL);
    check("movabsq $0x0ffffffc0fffffff,%r8;movabsq $0x0ffffffc0ffffffc,%r9;"
          "andq %rax,%r8;andq %rcx,%r9","POLY1305.MASKS",CRYPTO_STRONG);
    check("movabsq $0x0ffffffc0fffffff,%r8;movabsq $0x0ffffffc0ffffffc,%r9;"
          "orq %rax,%r8;orq %rcx,%r9",NULL,0);
    check("rorx $23,%eax,%ecx;rorx $15,%eax,%ebx;xor %ecx,%ebx;xor %eax,%ebx;"
          "rorx $17,%edi,%ecx;rorx $9,%edi,%ebx;xor %ecx,%ebx;xor %edi,%ebx",
          "SM3.PERM32",CRYPTO_STRONG);
    check("rorx $30,%eax,%ecx;rorx $22,%eax,%ebx;xor %ecx,%ebx;xor %eax,%ebx;"
          "rorx $14,%eax,%ecx;rorx $8,%eax,%edi;xor %ecx,%ebx;xor %edi,%ebx",
          "SM4.LINEAR",CRYPTO_STRONG);
    check("rorx $30,%eax,%ecx;rorx $22,%eax,%ebx;xor %ecx,%ebx;xor %eax,%ebx;"
          "rorx $14,%eax,%ecx;rorx $8,%edx,%edi;xor %ecx,%ebx;xor %edi,%ebx",NULL,0);
    check("addl $0xd76aa478,%eax;roll $7,%eax;addl $0xe8c7b756,%ebx;roll $12,%ebx;"
          "addl $0x242070db,%ecx;roll $17,%ecx;addl $0xc1bdceee,%edx;roll $22,%edx",
          "MD5.STEPS",CRYPTO_PARTIAL);
    check("addl $0xd76aa478,%eax;roll $7,%eax;addl $0xe8c7b756,%ebx;roll $12,%ebx;"
          "addl $0x242070db,%ecx;roll $17,%ecx;addl $0xaa,%edx;roll $22,%edx",NULL,0);
    check("addq %rbx,%rax;addq %rsi,%rax;xorq %rax,%rdx;rorq $32,%rdx;"
          "addq %rdx,%rcx;xorq %rcx,%rbx;rorq $24,%rbx;"
          "addq %rbx,%rax;addq %rdi,%rax;xorq %rax,%rdx;rorq $16,%rdx;"
          "addq %rdx,%rcx;xorq %rcx,%rbx;rolq $1,%rbx","BLAKE.G64",CRYPTO_STRONG);
    check("addl $0x5a827999,%eax;roll $5,%eax;rorl $2,%ebx;"
          "addl $0x5a827999,%ebx;roll $5,%ebx;rorl $2,%ecx;"
          "addl $0x5a827999,%ecx;roll $5,%ecx;rorl $2,%edx","SHA1.STEPS",CRYPTO_PARTIAL);
    check("rorx $27,%eax,%r8d;add %r8d,%esi;rorx $2,%eax,%edi;"
          "rorx $27,%ebx,%r8d;add %r8d,%esi;rorx $2,%ebx,%edi;"
          "rorx $27,%ecx,%r8d;add %r8d,%esi;rorx $2,%ecx,%edi;"
          "rorx $27,%edx,%r8d;add %r8d,%esi;rorx $2,%edx,%edi","SHA1.PAIRS",CRYPTO_PARTIAL);
    check("andl $0x3ffffff,%eax;andl $0x3ffff03,%ebx;andl $0x3ffc0ff,%ecx;"
          "andl $0x3f03fff,%edx;andl $0xfffff,%edi","POLY1305.MASKS",CRYPTO_STRONG);
    check("andl $0x3ffffff,%eax;andl $0x3ffff03,%ebx;andl $0x3ffc0ff,%ecx;"
          "andl $0x3f03fff,%edx;andl $0xffffe,%edi",NULL,0);
    check("leal (%eax,%edx),%esi;roll $7,%esi;xorl %esi,%ebx;"
          "leal (%eax,%ebx),%esi;roll $9,%esi;xorl %esi,%ecx;"
          "leal (%ecx,%ebx),%esi;roll $13,%esi;xorl %esi,%edx","SALSA.QR32.PART",CRYPTO_PARTIAL);
}

static void aggregate_tests(void)
{
    char ghash[] =
        "vpclmulqdq $17,%xmm2,%xmm0,%xmm1;vpclmulqdq $0,%xmm2,%xmm0,%xmm0;"
        "vpclmulqdq $0,%xmm6,%xmm3,%xmm3;vpxor %xmm0,%xmm1,%xmm4;vpxor %xmm4,%xmm3,%xmm3;"
        "vpslldq $8,%xmm3,%xmm4;vpxor %xmm4,%xmm0,%xmm0;"
        "vpsllq $57,%xmm0,%xmm3;vpsllq $62,%xmm0,%xmm4;vpxor %xmm3,%xmm4,%xmm4;"
        "vpsllq $63,%xmm0,%xmm3;vpxor %xmm3,%xmm4,%xmm4";
    check(ghash, "GHASH.REDUCE", CRYPTO_STRONG);
    char *source = strstr(ghash, "%xmm2");
    source[4] = '7';
    check(ghash, NULL, 0);
    source[4] = '2';
    strstr(ghash, "$63")[2] = '0';
    check(ghash, NULL, 0);
    static const unsigned offsets[] = {1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
    g_autoptr(GString) code = g_string_new(NULL);
    for (unsigned j = 0; j < G_N_ELEMENTS(offsets); j++) {
        g_string_append_printf(code, "movq %%rax,%%rbx;movq %%rax,%%rcx;shlq $%u,%%rbx;"
                               "shrq $%u,%%rcx;orq %%rbx,%%rcx;", offsets[j], 64-offsets[j]);
    }
    for (unsigned j = 0; j < 12; j++) g_string_append(code, "xorq %rcx,%rdx;");
    check(code->str, NULL, 0);
    g_string_append(code, "andq %rax,%rbx;andq %rcx,%rdx;andq %rbx,%rdi");
    check(code->str, "KECCAK.RHO64", CRYPTO_PARTIAL);
    check_at(code->str, NULL, 0, CRYPTO_STRONG);
    g_string_truncate(code, 0);
    for (unsigned j = 0; j < 4; j++) {
        for (unsigned k = 0; k < 4; k++)
            g_string_append_printf(code, "%sl %u(%%rsi, %%rdi, 4),%%e%cx;",
                                   k ? "xor" : "mov", 1024*k, "abcd"[j]);
    }
    check(code->str, "AES.TABLE4", CRYPTO_PARTIAL);
    *strstr(code->str, "2048") = '3';
    check(code->str, NULL, 0);

    /* A packed column consists of a full path from the same word.
     * Replacing a mask downgrades the match, losing the path removes it. */
    g_string_truncate(code, 0);
    for (unsigned j = 0; j < 4; j++) {
        char r = "abcd"[j];
        g_string_append_printf(code,
            "movl $0x80808080,%%r8d;andl %%e%cx,%%r8d;movl %%r8d,%%r9d;"
            "shrl $7,%%r8d;subl %%r8d,%%r9d;andl $0x1b1b1b1b,%%r9d;"
            "leal (%%r%cx,%%r%cx),%%r10d;andl $0xfefefefe,%%r10d;xorl %%r9d,%%r10d;"
            "movl %%e%cx,%%r11d;xorl %%r10d,%%e%cx;roll $24,%%e%cx;xorl %%r10d,%%e%cx;"
            "rorl $16,%%r11d;xorl %%r11d,%%e%cx;rorl $8,%%r11d;xorl %%r11d,%%e%cx;",
            r, r, r, r, r, r, r, r, r);
    }
    check(code->str, "AES.MIX32", CRYPTO_STRONG);
    *strstr(code->str, "80808080") = '7';
    check(code->str, "AES.MIX32", CRYPTO_PARTIAL);
    check_at(code->str, NULL, 0, CRYPTO_STRONG);
    g_string_replace(code, "shrl $7,", "shrl $6,", 0);
    check(code->str, NULL, 0);

    g_string_truncate(code, 0);
    for (unsigned j = 0; j < 8; j++)
        g_string_append_printf(code, "pxor %%xmm8,%%xmm%u;pshufb %%xmm9,%%xmm%u;", j, j);
    for (unsigned j = 0; j < 24; j++) g_string_append(code, "pxor %xmm1,%xmm0;");
    for (unsigned j = 0; j < 6; j++) g_string_append(code, "pand %xmm2,%xmm0;");
    check(code->str, "AES.BITSLICE", CRYPTO_PARTIAL);
    strstr(code->str, "%xmm9")[4] = '7';
    check(code->str, NULL, 0);

    g_string_assign(code, "vpandn %xmm0,%xmm1,%xmm2;vpsrld $4,%xmm2,%xmm2;vpand %xmm0,%xmm1,%xmm3;");
    for (unsigned j = 0; j < 10; j++)
        g_string_append(code, "vpxor %xmm2,%xmm3,%xmm4;vpshufb %xmm4,%xmm5,%xmm6;");
    check(code->str, "AES.VPERM", CRYPTO_PARTIAL);
    strstr(code->str, "$4")[1] = '3';
    check(code->str, NULL, 0);
}

/* All 24 register assignments, all 16 combinations of direction aliases,
 * then perturb one rotation at a time. No mutant should score 'strong'. */
static void mutation_tests(void)
{
    unsigned tested = 0;
    for (unsigned i = 0; i < 256; i++) {
        char r[4];
        unsigned mask = 0;
        for (unsigned j = 0; j < 4; j++) {
            unsigned reg = (i >> (j*2)) & 3;
            r[j] = "abcd"[reg];
            mask |= 1U << reg;
        }
        if (mask != 15) continue;
        for (unsigned aliases = 0; aliases < 16; aliases++) {
            for (unsigned change = 0; change <= 4; change++) {
                g_autoptr(GString) code = g_string_new(NULL);
                for (unsigned step = 0; step < 4; step++) {
                    static const unsigned left[] = {16,12,8,7};
                    unsigned amount = left[step] + (change == step);
                    bool right = aliases & (1U << step);
                    char a = r[(step & 1)*2], b = r[(step & 1)*2+1], d = r[(step & 1) ? 1 : 3];
                    g_string_append_printf(code, "add e%cx,e%cx;xor e%cx,e%cx;ro%c e%cx,%u;",
                                           a, b, d, a, right ? 'r' : 'l', d, right ? 32-amount : amount);
                }
                check_at(code->str, change == 4 ? "CHACHA.QR32" : NULL, CRYPTO_STRONG, CRYPTO_STRONG);
                tested++;
            }
        }
    }
    g_assert_cmpuint(tested, ==, 1920);
}

int main(void)
{
    isa_tests();
    check_reload_labels();
    spill_tests();
    pattern_tests();
    aggregate_tests();
    mutation_tests();
    g_print("OK  ISA, SIMD, data flow, alias clobbers, positive and negative controls\n");
    return 0;
}
