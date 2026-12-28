/* Local instruction profiling for x86. This is a private part of anchor.c.
 * Only disassembly and instruction bytes enter the matcher. There are no
 * register values, memory contents, symbols or process names in its input.
 *
 * One node represents one instruction, not a physical register. A write
 * creates a new value, and a register copy preserves the original one.
 * Comparing node pointers tests data dependencies even when the compiler
 * interleaves several independent rounds. Nodes live only during one scan.
 */
#ifndef ANCHOR_CRYPTO_MATCH_H
#define ANCHOR_CRYPTO_MATCH_H

/* Keccak can use 24 shift/shift/OR triples, plus 16 logical operations. */
enum { CRYPTO_EVIDENCE_MAX = 96, CRYPTO_REGISTERS = 48 };
typedef enum {
    OP_UNKNOWN, OP_ADD, OP_SUB, OP_XOR, OP_ROL, OP_SHL, OP_SHR, OP_OR, OP_SHUFFLE, OP_AND,
    OP_SWAP_HI, OP_SWAP_LO, OP_CLMUL, OP_LEFT_BYTES
} CryptoOp;

typedef struct CryptoInsn CryptoInsn;
struct CryptoInsn {
    struct qemu_plugin_insn *insn;
    uint64_t pc;
    char *text;
    uint8_t bytes[16], size;
    CryptoOp op;
    unsigned width, amount;
    bool covered, has_constant, vector, immediate_move, and_not;
    bool table_lookup, table_xor, stack_flow;
    unsigned char table_base, table_dest;
    uint32_t table_offset;
    uint64_t constant;
    CryptoInsn *a, *b, *left_shift, *right_shift;
};

typedef enum { CRYPTO_HINT, CRYPTO_PARTIAL, CRYPTO_STRONG, CRYPTO_EXACT } CryptoLevel;
static const char *const crypto_levels[] = { "hint", "partial", "strong", "exact" };

typedef struct {
    const char *id, *algorithm, *reason;
    CryptoLevel level;
    unsigned count;
    CryptoInsn *evidence[CRYPTO_EVIDENCE_MAX];
    bool instruction_only;
} CryptoMatch;

typedef void (*CryptoEmit)(const CryptoMatch *, void *);

static void crypto_evidence(CryptoMatch *m, CryptoInsn *op)
{
    if (!op || !op->text || m->count == CRYPTO_EVIDENCE_MAX) return;
    /* All evidence belongs to the same instruction array. Keep guest order. */
    unsigned pos = m->count;
    while (pos && m->evidence[pos - 1] > op) pos--;
    if (pos && m->evidence[pos - 1] == op) return;
    memmove(m->evidence + pos + 1, m->evidence + pos, (m->count - pos) * sizeof(op));
    m->evidence[pos] = op;
    m->count++;
    if (op->left_shift) {
        crypto_evidence(m, op->left_shift);
        crypto_evidence(m, op->right_shift);
    }
}

/* A cheap rejection test, never a classification. QEMU still has to decode
 * the complete mnemonic. In particular CRC32, XOR and random numbers alone
 * are not indications of a particular algorithm. */
enum { CHECK_ISA = 1, CHECK_ROTATION, CHECK_SHUFFLE, CHECK_TABLE, CHECK_MASK, CHECK_LEFT, CHECK_RIGHT };
static inline unsigned crypto_probe(const uint8_t *p, size_t n)
{
    if (n < 2) return 0;
    while (n > 1 && ((*p >= 0x40 && *p <= 0x4f) || *p == 0x66 || *p == 0x67 ||
                     *p == 0xf2 || *p == 0xf3 || *p == 0x64 || *p == 0x65 ||
                     *p == 0x2e || *p == 0x3e || *p == 0x26 || *p == 0x36)) {
        p++;
        n--;
    }
    if (n < 2) return 0;
    if (*p >= 0xb8 && *p <= 0xbf && n == 9) {
        uint64_t value;
        memcpy(&value, p + 1, sizeof(value));
        switch (GUINT64_FROM_LE(value)) {
        case UINT64_C(0x0ffffffc0fffffff): case UINT64_C(0x0ffffffc0ffffffc):
        case UINT64_C(0xffc0fffffff): case UINT64_C(0xfffffc0ffff): case UINT64_C(0xffffffc0f):
            return CHECK_MASK;
        }
    }
    if ((*p == 0x25 && n == 5) || (*p == 0x81 && n == 6 && (p[1] & 0x38) == 0x20)) {
        uint32_t value;
        memcpy(&value, p + n - 4, sizeof(value));
        switch (GUINT32_FROM_LE(value)) {
        case 0x0fffffff: case 0x0ffffffc: case 0x3ffffff: case 0x3ffff03:
        case 0x3ffc0ff: case 0x3f03fff: case 0xfffff: return CHECK_MASK;
        }
    }
    if ((*p == 0x33 || *p == 0x8b) && n >= 3 && (p[1] & 0xc7) != 0xc4 &&
        (p[1] & 7) == 4 && (p[2] >> 6) == 2) return CHECK_TABLE;
    if (*p == 0xc1 || *p == 0xd1) {
        switch ((p[1] >> 3) & 7) {
        case 0: case 1: return CHECK_ROTATION;
        case 4: return CHECK_LEFT;
        case 5: return CHECK_RIGHT;
        default: return 0;
        }
    }
    unsigned map, code;
    if (*p == 0x0f && n >= 3) {
        if (p[1] == 0x38 || p[1] == 0x3a) {
            map = p[1] == 0x38 ? 2 : 3;
            code = p[2];
        } else {
            map = 1;
            code = p[1];
        }
    } else if (*p == 0xc5 && n >= 4) {
        map = 1;
        code = p[2];
    } else if (*p == 0xc4 && n >= 5) {
        map = p[1] & 31;
        code = p[3];
    } else if (*p == 0x62 && n >= 6) {
        map = p[1] & 7;
        code = p[4];
    } else return 0;
    if (map == 2 && code == 0) return CHECK_SHUFFLE;
    if (map == 1 && code == 0x70 && p[n-1] == 0xb1) return CHECK_ROTATION;
    if (map == 1 && (code == 0x72 || code == 0x73)) return CHECK_ROTATION;
    if (map == 3 && code == 0xf0) return CHECK_ROTATION; /* RORX */
    if (map == 2 && ((code >= 0xc8 && code <= 0xcf) || (code >= 0xdb && code <= 0xdf) ||
                     code == 0xd8 || code == 0xd9 || code == 0xda)) return CHECK_ISA;
    if (map == 3 && (code == 0x44 || code == 0xcc || code == 0xce || code == 0xcf ||
                     code == 0xdf || code == 0xde)) return CHECK_ISA;
    return 0;
}

static void crypto_isa(CryptoInsn *op, CryptoLevel minimum, CryptoEmit emit, void *user)
{
    /* An explicit allowlist, including common disassembler aliases. No
     * substring matches in symbols, operands, labels or guest data. */
    static const struct {
        const char *names, *algorithm, *reason;
        CryptoLevel level;
    } rules[] = {
        { " aesenc vaesenc ", "AES", "Аппаратная инструкция одного раунда шифрования AES.", CRYPTO_EXACT },
        { " aesenclast vaesenclast ", "AES", "Инструкция последнего раунда AES. Её также используют как "
          "подстановку байтов, например в SM4. Для гипотезы об AES нужны другие признаки.", CRYPTO_EXACT },
        { " aesdec vaesdec ", "AES", "Аппаратная инструкция одного раунда расшифрования AES.", CRYPTO_EXACT },
        { " aesdeclast vaesdeclast ", "AES", "Инструкция последнего обратного раунда AES. Отдельная "
          "подстановка байтов не позволяет установить алгоритм функции.", CRYPTO_EXACT },
        { " aesimc vaesimc ", "AES", "Специализированное преобразование InvMixColumns для AES.", CRYPTO_EXACT },
        { " aeskeygenassist vaeskeygenassist ", "AES", "Специализированная инструкция расписания ключей AES.", CRYPTO_EXACT },
        { " sha1rnds4 sha1nexte sha1msg1 sha1msg2 ", "SHA-1",
          "Инструкция аппаратного расширения SHA для SHA-1.", CRYPTO_EXACT },
        { " sha256rnds2 sha256msg1 sha256msg2 ", "SHA-256 / SHA-224",
          "Инструкция SHA-256. У SHA-224 та же функция сжатия.", CRYPTO_EXACT },
        { " vsha512rnds2 vsha512msg1 vsha512msg2 ", "SHA-512 / SHA-384",
          "Векторная инструкция SHA-512. Вариант хеша по ней не определяется.", CRYPTO_EXACT },
        { " vsm3msg1 vsm3msg2 vsm3rnds2 ", "SM3", "Специализированная инструкция хеша SM3.", CRYPTO_EXACT },
        { " vsm4key4 vsm4rnds4 ", "SM4", "Специализированная инструкция блочного шифра SM4.", CRYPTO_EXACT },
        { " pclmulqdq pclmullqlqdq pclmulhqlqdq pclmullqhqdq pclmulhqhqdq "
          "vpclmulqdq vpclmullqlqdq vpclmulhqlqdq vpclmullqhqdq vpclmulhqhqdq ",
          "CLMUL", "Умножение без переноса встречается в GHASH и CRC. Одной инструкции для вывода об алгоритме мало.",
          CRYPTO_HINT },
        { " gf2p8mulb vgf2p8mulb gf2p8affineqb vgf2p8affineqb gf2p8affineinvqb vgf2p8affineinvqb ",
          "GFNI", "Операция в GF(2⁸) встречается и в кодах коррекции ошибок. Алгоритм не определён.", CRYPTO_HINT }
    };
    if (!op->text) return;
    const char *p = op->text;
    while (g_ascii_isspace(*p)) p++;
    size_t n = strcspn(p, " \t\r\n");
    if (!n || n > 24) return;
    char token[27] = { ' ' };
    for (size_t j = 0; j < n; j++) token[j+1] = g_ascii_tolower(p[j]);
    token[n+1] = ' ';
    for (size_t i = 0; i < G_N_ELEMENTS(rules); i++) {
        if (rules[i].level < minimum || !strstr(rules[i].names, token)) continue;
        char id[32] = "X86.";
        for (size_t j = 0; j < n; j++) id[4+j] = g_ascii_toupper(p[j]);
        CryptoMatch m = { .id = id, .algorithm = rules[i].algorithm,
                          .reason = rules[i].reason, .level = rules[i].level,
                          .instruction_only = g_str_has_suffix(id, "AESENCLAST") ||
                                              g_str_has_suffix(id, "AESDECLAST") };
        crypto_evidence(&m, op);
        emit(&m, user);
        return;
    }
}

static int crypto_register(const char *s, unsigned *width)
{
    if (*s == '%') s++;
    if ((s[0] == 'x' || s[0] == 'y' || s[0] == 'z') && s[1] == 'm' && s[2] == 'm') {
        char *end;
        unsigned long num = strtoul(s + 3, &end, 10);
        if (end != s + 3 && !*end && num < 32) {
            *width = 0; /* Vector element width comes from the operation. */
            return (int)num + 16;
        }
    }
    static const char *const names[] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" };
    if (*s != 'e' && *s != 'r') {
        static const char *const low[] = { "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil" };
        for (size_t j = 0; j < G_N_ELEMENTS(low); j++) {
            if (!strcmp(s, names[j])) { *width = 16; return (int)j; }
            if (!strcmp(s, low[j]) || (j < 4 && *s == *low[j] && s[1] == 'h' && !s[2])) {
                *width = 8;
                return (int)j;
            }
        }
        return -1;
    }
    *width = *s == 'e' ? 32 : 64;
    if (*s == 'r' && g_ascii_isdigit(s[1])) {
        char *end;
        unsigned long num = strtoul(s + 1, &end, 10);
        if (num >= 8 && num < 16 && (!*end || (!end[1] && strchr("dwb", *end)))) {
            *width = !*end ? 64 : *end == 'd' ? 32 : *end == 'w' ? 16 : 8;
            return (int)num;
        }
        return -1;
    }
    for (size_t i = 0; i < G_N_ELEMENTS(names); i++)
        if (!strcmp(s + 1, names[i])) return (int)i;
    return -1;
}

static bool crypto_number(const char *s, uint64_t *value)
{
    if (*s == '$') s++;
    if (*s != '-' && !g_ascii_isdigit(*s)) return false;
    char *end;
    *value = g_ascii_strtoull(s, &end, 0);
    return end != s && !*end;
}

/* QEMU normally returns AT&T syntax on x86. Normalize Intel operands to
 * source-first order as well. A memory address stays a single operand. */
static unsigned crypto_operands(char *s, char **args, bool *att)
{
    *att = strchr(s, '%') || strchr(s, '$');
    unsigned count = 0, depth = 0;
    char *first = s;
    for (char *p = s; ; p++) {
        if (*p == '(' || *p == '[') depth++;
        if ((*p == ')' || *p == ']') && depth) depth--;
        if (!*p || (*p == ',' && !depth)) {
            if (count == 4) return 0;
            bool last = !*p;
            *p = 0;
            args[count++] = g_strstrip(first);
            if (last) break;
            first = p + 1;
        }
    }
    if (!*att) {
        for (unsigned i = 0; i < count/2; i++) {
            char *tmp = args[i];
            args[i] = args[count-1-i];
            args[count-1-i] = tmp;
        }
    }
    return count;
}

static inline unsigned crypto_scalar_bit(int reg)
{
    return (unsigned)reg < 16 ? 1u << reg : 0;
}

static bool crypto_lea(char *source, CryptoInsn **regs, CryptoInsn *op, unsigned reloads)
{
    char *open = strchr(source, '(');
    if (!open) return false;
    *open++ = 0;
    uint64_t disp;
    if (*source) {
        if (!crypto_number(source, &disp)) return false;
        if ((uint32_t)disp) {
            op->has_constant = true;
            op->constant = (uint32_t)disp;
            return false;
        }
    }
    char *end = strchr(open, ')');
    if (!end || end[1]) return false;
    *end = 0;
    char *other = strchr(open, ',');
    if (!other) return false;
    *other++ = 0;
    char *scale = strchr(other, ',');
    if (scale) {
        *scale++ = 0;
        if (strcmp(g_strstrip(scale), "1")) return false;
    }
    unsigned ignored;
    int a = crypto_register(g_strstrip(open), &ignored), b = crypto_register(g_strstrip(other), &ignored);
    if (a < 0 || b < 0) return false;
    op->a = regs[a];
    op->b = regs[b];
    op->stack_flow = (reloads & (crypto_scalar_bit(a) | crypto_scalar_bit(b))) != 0;
    return true;
}

static void crypto_table_operand(CryptoInsn *op, const char *address, int dest, bool is_xor)
{
    char *end;
    uint64_t offset = g_ascii_strtoull(address, &end, 0);
    if (*end != '(' || !strstr(end, ", 4)")) return;
    unsigned width;
    char name[16];
    size_t n = strcspn(++end, ",");
    if (!n || n >= sizeof(name) || end[n] != ',') return;
    memcpy(name, end, n);
    name[n] = 0;
    int base = crypto_register(name, &width);
    if (base < 0 || base >= 16) return;
    op->table_lookup = true;
    op->table_xor = is_xor;
    op->table_base = (uint8_t)base;
    op->table_dest = (uint8_t)dest;
    op->table_offset = (uint32_t)offset;
}

/* Optional local spill tracking. No guest stack reads. Only direct scalar
 * stack/frame-relative accesses with a known size can share a value.
 * An arbitrary store, a change of base, an overlap or an unknown width
 * discards the frame. Never carry the map across independent scans. */
enum { CRYPTO_SPILLS = 32 };
typedef struct {
    unsigned used, base;
    /* A MOV can alias an earlier node. Mark the consuming operation, not
     * that shared node or unrelated uses of the original register. */
    unsigned reloads;
    struct { int offset; unsigned width; } slots[CRYPTO_SPILLS];
} CryptoFrame;

static int crypto_spill(CryptoFrame *frame, const char *mn, const char *arg, bool att,
                        bool store, CryptoInsn **regs, unsigned *bits)
{
    char expr[64];
    if (g_strlcpy(expr, arg, sizeof(expr)) >= sizeof(expr)) return -1;
    unsigned width = 0;
    char *start, *end;
    const char *base;
    if (att) {
        char *bracket = strchr(expr, '(');
        if (!bracket || bracket[1] != '%' || strlen(bracket) != 6 || bracket[5] != ')') return -1;
        start = expr;
        *bracket = bracket[5] = 0;
        base = bracket + 2;
        size_t len = strlen(mn);
        if (len >= 3 && (mn[len-1] == 'l' || mn[len-1] == 'q'))
            width = mn[len-1] == 'l' ? 32 : 64;
    } else {
        if (g_str_has_prefix(expr, "dword ptr [")) width = 32;
        else if (g_str_has_prefix(expr, "qword ptr [")) width = 64;
        else return -1;
        start = strchr(expr, '[') + 1;
        char *close = strchr(start, ']');
        if (!close || close[1] || close-start < 3) return -1;
        *close = 0;
        char *out = start;
        for (char *p = start; *p; p++) if (*p != ' ') *out++ = *p;
        *out = 0;
        if (out-start < 3) return -1;
        base = !strncmp(start, "rbp", 3) ? "rbp" : !strncmp(start, "ebp", 3) ? "ebp" :
               !strncmp(start, "rsp", 3) ? "rsp" : !strncmp(start, "esp", 3) ? "esp" : "";
        start += 3;
        if (*start && *start != '+' && *start != '-') return -1;
    }
    unsigned id = !strcmp(base, "rbp") ? 1 : !strcmp(base, "rsp") ? 2 :
                  !strcmp(base, "ebp") ? 3 : !strcmp(base, "esp") ? 4 : 0;
    if (!id || !width) return -1;
    static const char *const scalar[] = {"mov","add","sub","xor","and","or","shl","sal","shr","rol","ror",NULL};
    char name[16];
    if (g_strlcpy(name, mn, sizeof(name)) >= sizeof(name)) return -1;
    if (att) name[strlen(name)-1] = 0;
    if (!g_strv_contains(scalar, name)) return -1;
    gint64 disp = 0;
    if (*start) {
        disp = g_ascii_strtoll(start, &end, 0);
        if (*end || end == start || disp < -65536 || disp > 65536) return -1;
    }
    if (frame->used && frame->base != id) return -1;
    for (unsigned i = 0; i < frame->used; i++) {
        int off = frame->slots[i].offset;
        unsigned w = frame->slots[i].width;
        if (disp == off && width == w) {
            *bits = width;
            return CRYPTO_REGISTERS + (int)i;
        }
        if (disp < off + (int)w/8 && off < disp + width/8) return -1;
    }
    if (!store || strcmp(name, "mov") || frame->used == CRYPTO_SPILLS) return -1;
    unsigned slot = frame->used++;
    frame->base = id;
    frame->slots[slot].offset = (int)disp;
    frame->slots[slot].width = width;
    *bits = width;
    regs[CRYPTO_REGISTERS+slot] = NULL;
    return CRYPTO_REGISTERS + (int)slot;
}

static bool crypto_is_vector(int reg)
{
    return reg >= 16 && reg < CRYPTO_REGISTERS;
}


static void crypto_decode(CryptoInsn *op, CryptoInsn **regs, CryptoFrame *frame)
{
    char buf[192];
    if (!op->text || g_strlcpy(buf, op->text, sizeof(buf)) >= sizeof(buf)) {
        if (frame) frame->used = 0;
        return;
    }
    char *mn = g_strstrip(buf);
    for (char *p = mn; *p; p++) *p = g_ascii_tolower(*p);
    char *sep = strpbrk(mn, " \t");
    if (!sep) {
        if (frame && strcmp(mn, "nop")) frame->used = 0;
        if (!strcmp(mn, "cpuid")) {
            for (unsigned r = 0; r < 4; r++) regs[r] = op;
            if (frame) frame->reloads &= ~15u;
        }
        if (!strcmp(mn, "rdtsc") || !strcmp(mn, "rdtscp")) {
            regs[0] = regs[2] = op;
            if (mn[5]) regs[1] = op;
            if (frame) frame->reloads &= ~(mn[5] ? 7u : 5u);
        }
        if (!strcmp(mn, "vzeroall") || !strcmp(mn, "vzeroupper"))
            for (unsigned r = 16; r < CRYPTO_REGISTERS; r++) regs[r] = op;
        return;
    }
    *sep++ = 0;
    char *args[4];
    bool att;
    unsigned n = crypto_operands(sep, args, &att);
    if (!n) { if (frame) frame->used = 0; return; }
    int dest = crypto_register(args[n-1], &op->width);
    if (n == 1 && (g_str_has_prefix(mn, "mul") || g_str_has_prefix(mn, "imul") ||
                   g_str_has_prefix(mn, "div") || g_str_has_prefix(mn, "idiv"))) {
        regs[0] = regs[2] = op;
        if (frame) frame->reloads &= ~5u;
        return;
    }
    unsigned ignored;
    int src = n < 2 ? -1 : crypto_register(args[n-2], &ignored);
    if (frame) {
        if (dest == 4 || dest == 5 || g_str_has_prefix(mn, "push") || g_str_has_prefix(mn, "pop") ||
            g_str_has_prefix(mn, "xchg") || g_str_has_prefix(mn, "xadd") ||
            g_str_has_prefix(mn, "cmpxchg") || g_str_has_prefix(mn, "enter")) frame->used = 0;
        if (dest < 0) {
            if (n == 2) dest = crypto_spill(frame, mn, args[1], att, true, regs, &op->width);
            if (dest < 0) frame->used = 0;
        } else if (frame->used && n == 2 && src < 0 && !crypto_is_vector(dest)) {
            unsigned width;
            src = crypto_spill(frame, mn, args[0], att, false, regs, &width);
            if (src >= 0 && op->width != width) src = -1;
        }
        op->stack_flow = dest >= CRYPTO_REGISTERS || src >= CRYPTO_REGISTERS;
    }
    if (dest < 0) return;
    CryptoInsn *old = regs[dest];
    int src2 = n < 3 ? -1 : crypto_register(args[n-3], &ignored);
    uint64_t imm = 0;
    bool number = crypto_number(args[0], &imm);
    if (number) {
        op->has_constant = true;
        op->constant = op->width == 64 ? imm : (uint32_t)imm;
    }
    /* Treat unknown writes as fresh values. Do not propagate arithmetic
     * through loads or infer anything from the contents of a shuffle mask. */
    if (g_str_has_prefix(mn, "xchg") || g_str_has_prefix(mn, "xadd") ||
        g_str_has_prefix(mn, "cmpxchg") || g_str_has_prefix(mn, "mulx")) {
        regs[dest] = op;
        if (src >= 0) regs[src] = op;
        if (frame) frame->reloads &= ~(crypto_scalar_bit(dest) | crypto_scalar_bit(src));
        if (g_str_has_prefix(mn, "cmpxchg")) {
            regs[0] = op;
            if (frame) frame->reloads &= ~1u;
        }
        return;
    }
    if (g_str_has_prefix(mn, "cmp") || g_str_has_prefix(mn, "test") ||
        g_str_has_prefix(mn, "nop") || g_str_has_prefix(mn, "push")) return;
    unsigned reloads = frame ? frame->reloads : 0;
    if (frame) frame->reloads &= ~crypto_scalar_bit(dest);
    regs[dest] = op;
    if (n < 2 || (op->width && op->width < 32)) return;
    bool vector = op->vector = crypto_is_vector(dest);
    bool vex = vector && mn[0] == 'v';
    if (vex) mn++;
    size_t len = strlen(mn);
    if (!vector && (len > 3 || !strcmp(mn, "orl") || !strcmp(mn, "orq")) &&
        (mn[len-1] == 'l' || mn[len-1] == 'q')) mn[len-1] = 0;
    op->immediate_move = number && (!strcmp(mn, "mov") || !strcmp(mn, "movabs"));
    op->and_not = !strcmp(mn, "andn") || !strcmp(mn, "pandn") || !strcmp(mn, "pandnq");
    if (att && op->width == 32 && src < 0 && (!strcmp(mn, "mov") || !strcmp(mn, "xor")))
        crypto_table_operand(op, args[0], dest, !strcmp(mn, "xor"));
    if (!strcmp(mn, "mov") || !strcmp(mn, "movdqa") || !strcmp(mn, "movdqu") ||
        !strcmp(mn, "movaps") || !strcmp(mn, "movups") || !strcmp(mn, "movdqa32") ||
        !strcmp(mn, "movdqu32") || !strcmp(mn, "movdqa64") || !strcmp(mn, "movdqu64")) {
        if (src >= 0 && crypto_is_vector(src) == vector) {
            regs[dest] = regs[src] == op ? old : regs[src];
            if (frame && (src >= CRYPTO_REGISTERS || (reloads & crypto_scalar_bit(src))))
                frame->reloads |= crypto_scalar_bit(dest);
        }
        return;
    }
    if (!strcmp(mn, "lea")) {
        regs[dest] = old;
        if (crypto_lea(args[0], regs, op, reloads)) op->op = OP_ADD;
        regs[dest] = op;
        return;
    }
    if (reloads & (crypto_scalar_bit(src) | crypto_scalar_bit(n == 2 ? dest : src2)))
        op->stack_flow = true;
    op->a = n == 2 ? old : src < 0 ? NULL : src == dest ? old : regs[src];
    op->b = n == 2 ? (src < 0 ? NULL : src == dest ? old : regs[src]) :
                    (src2 < 0 ? NULL : src2 == dest ? old : regs[src2]);
    if (vector) op->width = (len && mn[len-1] == 'q') ? 64 : 32;
    if (!strcmp(mn, "add") || !strcmp(mn, "paddd") || !strcmp(mn, "paddq")) op->op = OP_ADD;
    else if (!strcmp(mn, "sub")) op->op = OP_SUB;
    else if (!strcmp(mn, "xor") || !strcmp(mn, "pxor") || !strcmp(mn, "pxord") ||
             !strcmp(mn, "pxorq") || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd")) op->op = OP_XOR;
    else if (!strcmp(mn, "and") || !strcmp(mn, "andn") || !strcmp(mn, "pand") ||
             !strcmp(mn, "pandn") || !strcmp(mn, "pandq") || !strcmp(mn, "pandnq")) op->op = OP_AND;
    else if (!strcmp(mn, "or") || !strcmp(mn, "por") || !strcmp(mn, "pord") ||
             !strcmp(mn, "porq")) op->op = OP_OR;
    else if (!strcmp(mn, "pshufb")) op->op = OP_SHUFFLE;
    else if (vector && number && !strcmp(mn, "pslldq") && imm == 8) op->op = OP_LEFT_BYTES;
    else if (vector && ((!strcmp(mn, "pclmulqdq") && number) ||
                        !strcmp(mn, "pclmullqlqdq") || !strcmp(mn, "pclmulhqhqdq"))) {
        op->op = OP_CLMUL;
        op->amount = number ? (unsigned)imm & 0x11 : !strcmp(mn, "pclmulhqhqdq") ? 0x11 : 0;
        if (!vex && number) {
            op->b = op->a;
            op->a = old;
        }
    }
    else if (number && imm == 0xb1 && !strcmp(mn, "pshufd")) {
        /* Swap the two dwords of each qword. */
        op->op = OP_ROL;
        op->width = 64;
        op->amount = 32;
    } else if (number && imm == 0xb1 && (!strcmp(mn, "pshufhw") || !strcmp(mn, "pshuflw"))) {
        op->op = !strcmp(mn, "pshufhw") ? OP_SWAP_HI : OP_SWAP_LO;
        if (op->a && op->a->op == (op->op == OP_SWAP_HI ? OP_SWAP_LO : OP_SWAP_HI)) {
            op->left_shift = op->a;
            op->a = op->a->a;
            op->op = OP_ROL;
            op->width = 32;
            op->amount = 16;
        }
    }
    else if (number) {
        if (!strcmp(mn, "rol") || !strcmp(mn, "prold") || !strcmp(mn, "prolq")) {
            op->op = OP_ROL;
            op->amount = imm % op->width;
        } else if (!strcmp(mn, "ror") || !strcmp(mn, "rorx") || !strcmp(mn, "prord") ||
                   !strcmp(mn, "prorq")) {
            op->op = OP_ROL;
            op->amount = (op->width - imm % op->width) % op->width;
        } else if (!strcmp(mn, "shl") || !strcmp(mn, "sal") || !strcmp(mn, "pslld") ||
                   !strcmp(mn, "psllq")) {
            op->op = OP_SHL;
            op->amount = imm < op->width ? (unsigned)imm : 0;
        } else if (!strcmp(mn, "shr") || !strcmp(mn, "psrld") || !strcmp(mn, "psrlq")) {
            op->op = OP_SHR;
            op->amount = imm < op->width ? (unsigned)imm : 0;
        }
    }
    /* Disjoint shifted bit ranges also combine exactly with addition,
     * including a packed byte add with no carries between lanes. */
    if ((op->op == OP_OR || op->op == OP_XOR || op->op == OP_ADD ||
         !strcmp(mn, "paddb") || !strcmp(mn, "paddw")) && op->a && op->b) {
        CryptoInsn *l = op->a, *r = op->b;
        if (l->op == OP_SHR) { l = op->b; r = op->a; }
        /* x+x is also a one-bit left shift within the same lane. */
        unsigned amount = l->op == OP_SHL ? l->amount :
                          l->op == OP_ADD && l->a == l->b ? 1 : 0;
        if (amount && r->op == OP_SHR && l->a && l->a == r->a &&
            l->width == r->width && amount + r->amount == l->width) {
            op->op = OP_ROL;
            op->a = l->a;
            op->left_shift = l;
            op->right_shift = r;
            op->width = l->width;
            op->amount = amount;
        }
    }
}

typedef struct {
    const char *id, *algorithm, *component, *caveat;
    unsigned width, angles[4];  /* Canonical left rotations. */
    bool extra_add;
} MixRule;

static const MixRule mix_rules[] = {
    { "CHACHA.QR32", "ChaCha20", "четверть раунда ChaCha (RFC 8439, §2.1)",
      "Та же операция есть в ChaCha8, ChaCha12 и XChaCha. Число раундов не установлено.",
      32, {16, 12, 8, 7}, false },
    { "BLAKE.G32", "BLAKE2s / BLAKE3", "функция G семейства BLAKE",
      "Вращения вправо на 16, 12, 8 и 7 бит общие для нескольких вариантов BLAKE.",
      32, {16, 20, 24, 25}, true },
    { "BLAKE.G64", "BLAKE2b", "64-битная функция G семейства BLAKE",
      "Для BLAKE2b характерны вращения вправо на 32, 24, 16 и 63 бита.",
      64, {32, 40, 48, 1}, true }
};

typedef struct {
    CryptoInsn *sum, *extra, *acc, *input, *mix, *other, *result;
} MixStep;

static bool crypto_rotation(const CryptoInsn *node, const MixRule *rule, unsigned index)
{
    if (!node || node->covered) return false;
    /* Byte-aligned rotations are often compiled as PSHUFB. Without the
     * mask they are unknown, never direct evidence for a rotation count. */
    if (node->op == OP_SHUFFLE)
        return rule->angles[index] % 8 == 0;
    return node->op == OP_ROL && node->width == rule->width && node->amount == rule->angles[index];
}

static bool crypto_chain(const MixRule *rule, MixStep steps[4], unsigned start, unsigned end,
                         unsigned i, CryptoInsn *rot)
{
    if (!crypto_rotation(rot, rule, i) || !rot->a || rot->a->op != OP_XOR) return false;
    CryptoInsn *mix = rot->a;
    if (!mix->a || !mix->b || mix->a == mix->b || (!mix->vector && mix->width != rule->width)) return false;
    for (unsigned side = 0; side < 2; side++) {
        CryptoInsn *sum = side ? mix->b : mix->a;
        CryptoInsn *other = side ? mix->a : mix->b;
        if (sum->op != OP_ADD || sum->width != rule->width ||
            (i + 2 < end && steps[i+2].acc != sum)) continue;
        /* BLAKE's first and third sums also take a message word. Accept
         * either association of the adds. A load need not be inspected. */
        unsigned forms = rule->extra_add && !(i & 1) ? 3 : 1;
        for (unsigned form = 0; form < forms; form++) {
            CryptoInsn *arg[3] = { sum->a, sum->b, NULL };
            CryptoInsn *extra = NULL;
            if (form) {
                extra = arg[form-1];
                if (!extra || extra->op != OP_ADD || extra->width != rule->width) continue;
                arg[form-1] = extra->a;
                arg[2] = extra->b;
            }
            unsigned terms = form ? 3 : 2;
            for (unsigned x = 0; x < terms; x++) {
                CryptoInsn *input = arg[x];
                if (!input || input == other || (i + 1 < end && steps[i+1].other != input)) continue;
                for (unsigned y = 0; y < terms; y++) {
                    CryptoInsn *acc = arg[y];
                    if (!acc || acc == input || acc == other) continue;
                    steps[i] = (MixStep){ sum, extra, acc, input, mix, other, rot };
                    if (i > start) {
                        if (crypto_chain(rule, steps, start, end, i-1, input)) return true;
                    } else {
                        CryptoInsn *fourth = steps[i+1].acc;
                        if (fourth != acc && fourth != input && fourth != other) return true;
                    }
                }
            }
        }
    }
    return false;
}

static void crypto_mixes(CryptoInsn *ops, size_t count, CryptoLevel minimum,
                         CryptoEmit emit, void *user)
{
    /* Longest matches take precedence over their own nested prefixes. */
    for (unsigned length = 4; length >= (minimum >= CRYPTO_STRONG ? 4u : 2u); length--) {
        for (size_t j = 0; j < count; j++) {
            CryptoInsn *last = &ops[j];
            if (last->covered || (last->op != OP_ROL && last->op != OP_SHUFFLE)) continue;
            for (size_t r = 0; r < G_N_ELEMENTS(mix_rules) && !last->covered; r++) {
                const MixRule *rule = &mix_rules[r];
                for (unsigned start = 0; start + length <= 4; start++) {
                    MixStep steps[4];
                    unsigned end = start + length;
                    if (!crypto_chain(rule, steps, start, end, end-1, last)) continue;
                    unsigned unknown = 0;
                    for (unsigned k = start; k < end; k++)
                        unknown += steps[k].result->op == OP_SHUFFLE;
                    if (length - unknown < 2) continue;
                    CryptoLevel level = length == 4 && !unknown ? CRYPTO_STRONG : CRYPTO_PARTIAL;
                    if (level < minimum) continue;
                    char id[40], reason[768], angles[64] = "";
                    g_snprintf(id, sizeof(id), "%s%s", rule->id, length == 4 ? "" : ".PART");
                    CryptoMatch m = { .id = id, .algorithm = rule->algorithm,
                                      .reason = reason, .level = level };
                    for (unsigned k = start; k < end; k++) {
                        MixStep *s = &steps[k];
                        s->result->covered = true;
                        crypto_evidence(&m, s->extra);
                        crypto_evidence(&m, s->sum);
                        crypto_evidence(&m, s->mix);
                        crypto_evidence(&m, s->result);
                        if (k > start) g_strlcat(angles, " → ", sizeof(angles));
                        if (s->result->op == OP_SHUFFLE) g_strlcat(angles, "?", sizeof(angles));
                        else {
                            char angle[12];
                            g_snprintf(angle, sizeof(angle), "%u", rule->angles[k]);
                            g_strlcat(angles, angle, sizeof(angles));
                        }
                    }
                    g_snprintf(reason, sizeof(reason),
                        "Совпали шаги %u–%u из 4. Признак — %s. Связанные сложения и XOR, "
                        "повороты %u-битных слов влево на %s бит. %s%s",
                        start+1, end, rule->component, rule->width, angles,
                        unknown ? "Знак ? обозначает перестановку байтов с неизвестной маской. " : "",
                        rule->caveat);
                    emit(&m, user);
                    break;
                }
            }
        }
    }
}

/* Salsa uses XOR of a rotated sum, not rotation of an XOR. The output of
 * each step and one previous input feed the next sum. */
typedef struct {
    CryptoInsn *sum, *result, *rotate, *part, *left, *right;
} SalsaStep;

static bool crypto_salsa_chain(CryptoInsn *op, unsigned i, SalsaStep *steps, CryptoInsn *required)
{
    static const unsigned left[] = {7, 9, 13, 18};
    if (!op || op->op != OP_XOR || op->covered || !op->a || !op->b || op->a == op->b ||
        (!op->vector && op->width != 32)) return false;
    for (unsigned side = 0; side < 2; side++) {
        CryptoInsn *rot = side ? op->a : op->b;
        SalsaStep step = { .result = op };
        if (rot->op == OP_ROL && rot->width == 32 && rot->amount == left[i]) {
            step.rotate = rot;
            step.sum = rot->a;
        } else if (rot->op == OP_XOR && rot->a && rot->b) {
            /* Some SIMD code distributes the XOR over the two shifts. */
            CryptoInsn *tail = side ? op->b : op->a;
            for (unsigned j = 0; j < 2; j++) {
                CryptoInsn *l = j ? rot->b : rot->a, *r = tail;
                if (l->op == OP_SHR) { r = l; l = tail; }
                if (l->op != OP_SHL || r->op != OP_SHR || l->width != 32 || r->width != 32 ||
                    l->amount != left[i] || r->amount != 32-left[i] || !l->a || l->a != r->a) continue;
                step.left = l;
                step.right = r;
                step.part = rot;
                step.sum = l->a;
                break;
            }
        }
        CryptoInsn *sum = step.sum;
        if (!sum || sum->op != OP_ADD || sum->width != 32 || !sum->a || !sum->b ||
            sum->a == sum->b || (required && sum->a != required && sum->b != required)) continue;
        steps[i] = step;
        if (i == 0) return true;
        if ((!required || required == sum->a) &&
            crypto_salsa_chain(sum->a, i-1, steps, sum->b)) return true;
        if ((!required || required == sum->b) &&
            crypto_salsa_chain(sum->b, i-1, steps, sum->a)) return true;
    }
    return false;
}

static void crypto_salsa(CryptoInsn *ops, size_t count, CryptoLevel minimum,
                         CryptoEmit emit, void *user)
{
    for (unsigned length = 4; length >= (minimum >= CRYPTO_STRONG ? 4u : 3u); length--) {
        for (size_t i = 0; i < count; i++) {
            SalsaStep steps[4];
            if (!crypto_salsa_chain(&ops[i], length-1, steps, NULL)) continue;
            CryptoMatch m = { .id = length == 4 ? "SALSA.QR32" : "SALSA.QR32.PART",
                .algorithm = "Salsa20", .level = length == 4 ? CRYPTO_STRONG : CRYPTO_PARTIAL,
                .reason = length == 4 ?
                    "Четыре связанных шага четверти раунда Salsa. Повороты 32-битных сумм на 7 → 9 → 13 → 18 бит перед XOR. Число раундов неизвестно." :
                    "Первые три связанных шага четверти раунда Salsa. Повороты 32-битных сумм на 7 → 9 → 13 бит перед XOR." };
            for (unsigned k = 0; k < length; k++) {
                SalsaStep *step = &steps[k];
                step->result->covered = true;
                crypto_evidence(&m, step->sum);
                crypto_evidence(&m, step->rotate);
                crypto_evidence(&m, step->left);
                crypto_evidence(&m, step->right);
                crypto_evidence(&m, step->part);
                crypto_evidence(&m, step->result);
            }
            emit(&m, user);
        }
    }
}

/* FIPS 180-4, sections 4.1.2 and 4.1.3. All three terms must be
 * combined by XOR and derived from exactly the same input word. */
static void crypto_sha2(CryptoInsn *op, CryptoEmit emit, void *user)
{
    static const struct {
        unsigned width, first, second, third;
        bool shift;
        const char *id, *name;
    } rules[] = {
        {32, 2, 13, 22, false, "SHA2.32.BIG0", "Σ0"},
        {32, 6, 11, 25, false, "SHA2.32.BIG1", "Σ1"},
        {32, 7, 18, 3, true, "SHA2.32.SMALL0", "σ0"},
        {32, 17, 19, 10, true, "SHA2.32.SMALL1", "σ1"},
        {64, 28, 34, 39, false, "SHA2.64.BIG0", "Σ0"},
        {64, 14, 18, 41, false, "SHA2.64.BIG1", "Σ1"},
        {64, 1, 8, 7, true, "SHA2.64.SMALL0", "σ0"},
        {64, 19, 61, 6, true, "SHA2.64.SMALL1", "σ1"}
    };
    if (op->op != OP_XOR || !op->a || !op->b) return;
    CryptoInsn *pair = op->a->op == OP_XOR ? op->a : op->b;
    if (pair->op != OP_XOR || !pair->a || !pair->b) return;
    CryptoInsn *terms[] = { pair->a, pair->b, pair == op->a ? op->b : op->a };
    unsigned width = terms[0]->width, shift = 0;
    if ((width != 32 && width != 64) || (!op->vector && op->width != width) ||
        (!pair->vector && pair->width != width)) return;
    uint64_t rotations = 0;
    /* A compiler may reuse a previous rotation as the input of the next.
     * Sum its distances only up to the nearest common input node. */
    CryptoInsn *base = terms[0]->a;
    for (unsigned depth = 0; depth < 3 && base; depth++) {
        bool common = true;
        for (unsigned j = 1; j < 3; j++) {
            CryptoInsn *p = terms[j]->a;
            for (unsigned k = 0; k < 2 && p && p != base && p->op == OP_ROL && p->width == width; k++)
                p = p->a;
            if (p != base) common = false;
        }
        if (common) break;
        if (base->op != OP_ROL || base->width != width || depth == 2) return;
        base = base->a;
    }
    if (!base) return;
    for (unsigned j = 0; j < 3; j++) {
        CryptoInsn *t = terms[j];
        if (width != t->width || !t->amount) return;
        if (t->op == OP_ROL) {
            unsigned amount = t->amount;
            for (CryptoInsn *p = t->a; p != base; p = p->a)
                amount = (amount + p->amount) % width;
            if (!amount) return;
            rotations |= UINT64_C(1) << (width - amount);
        } else if (t->op == OP_SHR && !shift && t->a == base) shift = t->amount;
        else return;
    }
    for (size_t j = 0; j < G_N_ELEMENTS(rules); j++) {
        if (width != rules[j].width || shift != (rules[j].shift ? rules[j].third : 0)) continue;
        uint64_t expected = (UINT64_C(1) << rules[j].first) | (UINT64_C(1) << rules[j].second);
        if (!shift) expected |= UINT64_C(1) << rules[j].third;
        if (rotations != expected) continue;
        char reason[448];
        g_snprintf(reason, sizeof(reason), "Функция %s из SHA-2 (FIPS 180-4). XOR трёх "
                   "преобразований одного %u-битного слова. Повороты вправо на %u и %u, %s на %u бит.",
                   rules[j].name, width, rules[j].first, rules[j].second,
                   shift ? "логический сдвиг вправо" : "поворот вправо", rules[j].third);
        CryptoMatch m = { .id = rules[j].id, .algorithm = width == 32 ?
                          "SHA-256 / SHA-224" : "SHA-512 / SHA-384",
                          .reason = reason, .level = CRYPTO_STRONG };
        crypto_evidence(&m, op);
        crypto_evidence(&m, pair);
        for (unsigned k = 0; k < 3; k++)
            for (CryptoInsn *p = terms[k]; p != base; p = p->a) crypto_evidence(&m, p);
        emit(&m, user);
        return;
    }
}

/* A single CLMUL is also common in CRC. Require both halves of a
 * carry-less product, the XOR cross term, its 8-byte lane shift, then
 * the three dependent shifts of the reflected GHASH reduction. */
static void crypto_ghash(CryptoInsn *end, CryptoEmit emit, void *user)
{
    if (end->op != OP_XOR || !end->vector || !end->a || !end->b) return;
    CryptoInsn *pair = end->a->op == OP_XOR ? end->a : end->b;
    if (pair->op != OP_XOR || !pair->a || !pair->b) return;
    CryptoInsn *shifts[] = {pair->a, pair->b, pair == end->a ? end->b : end->a};
    CryptoInsn *word = shifts[0]->a;
    if (!word || word->op != OP_XOR || !word->a || !word->b) return;
    unsigned width = shifts[0]->width, offsets = 0;
    if (width != 32 && width != 64) return;
    for (unsigned i = 0; i < 3; i++) {
        CryptoInsn *s = shifts[i];
        if (s->op != OP_SHL || !s->vector || s->a != word || s->width != width ||
            s->amount >= width || width - s->amount > 7) return;
        offsets |= 1U << (width - s->amount);
    }
    if (offsets != ((1U << 7) | (1U << 2) | (1U << 1))) return;
    CryptoInsn *lo = word->a->op == OP_CLMUL ? word->a : word->b;
    CryptoInsn *lane = lo == word->a ? word->b : word->a;
    if (lo->op != OP_CLMUL || lo->amount || !lo->a || !lo->b ||
        lane->op != OP_LEFT_BYTES || !lane->a) return;
    CryptoInsn *cross = lane->a;
    if (cross->op != OP_XOR || !cross->a || !cross->b) return;
    CryptoInsn *two = cross->a->op == OP_XOR ? cross->a : cross->b;
    if (two->op != OP_XOR || !two->a || !two->b) return;
    CryptoInsn *products[] = {two->a, two->b, two == cross->a ? cross->b : cross->a};
    bool low = false, high = false;
    for (unsigned i = 0; i < 3; i++) {
        CryptoInsn *term = products[i];
        if (term->op != OP_CLMUL || term == products[(i+1)%3]) return;
        low |= term == lo;
        high |= term->amount == 0x11 && ((term->a == lo->a && term->b == lo->b) ||
                                        (term->b == lo->a && term->a == lo->b));
    }
    if (!low || !high) return;
    char reason[512];
    g_snprintf(reason, sizeof(reason), "Три CLMUL, включая младшие и старшие половины одной пары, "
               "связаны через XOR и сдвиг на 8 байт. Затем XOR объединяет сдвиги одного слова "
               "влево на %u, %u и %u бит. Признак редукции GHASH. По нему нельзя установить режим шифрования.",
               width-7, width-2, width-1);
    CryptoMatch m = { .id = "GHASH.REDUCE", .algorithm = "GHASH", .level = CRYPTO_STRONG,
                      .reason = reason };
    for (unsigned i = 0; i < 3; i++) {
        crypto_evidence(&m, products[i]);
        crypto_evidence(&m, shifts[i]);
    }
    crypto_evidence(&m, two);
    crypto_evidence(&m, cross);
    crypto_evidence(&m, lane);
    crypto_evidence(&m, word);
    crypto_evidence(&m, pair);
    crypto_evidence(&m, end);
    emit(&m, user);
}

/* SM3 P0 and P1 each combine an original 32-bit word with two different
 * rotations of that same value. Require repetition or both permutations. */
static void crypto_sm3(CryptoInsn *ops, size_t count, CryptoLevel minimum,
                       CryptoEmit emit, void *user)
{
    CryptoMatch m = { .id = "SM3.PERM32", .algorithm = "SM3" };
    unsigned p0 = 0, p1 = 0;
    for (size_t j = 0; j < count; j++) {
        CryptoInsn *end = &ops[j];
        if (end->op != OP_XOR || !end->a || !end->b) continue;
        for (unsigned side = 0; side < 2; side++) {
            CryptoInsn *pair = side ? end->a : end->b;
            if (pair->op != OP_XOR || !pair->a || !pair->b) continue;
            CryptoInsn *term[] = { pair->a, pair->b, side ? end->b : end->a };
            bool matched = false;
            for (unsigned k = 0; k < 3; k++) {
                CryptoInsn *x = term[k], *a = term[(k+1)%3], *b = term[(k+2)%3];
                if (a->op != OP_ROL || b->op != OP_ROL || a->width != 32 || b->width != 32 ||
                    a->a != x || b->a != x) continue;
                unsigned low = MIN(a->amount,b->amount), high = MAX(a->amount,b->amount);
                if (low == 9 && high == 17) p0++;
                else if (low == 15 && high == 23) p1++;
                else continue;
                crypto_evidence(&m, a);
                crypto_evidence(&m, b);
                crypto_evidence(&m, pair);
                crypto_evidence(&m, end);
                matched = true;
                break;
            }
            if (matched) break;
        }
        if (p0 && p1) break;
        if (p0 + p1 == 3) break;
    }
    if (p0 + p1 < 2) return;
    m.level = p0 && p1 ? CRYPTO_STRONG : CRYPTO_PARTIAL;
    if (m.level < minimum) return;
    m.reason = p0 && p1 ? "Совпали P0 и P1 из SM3. В каждой функции XOR объединяет исходное "
               "32-битное слово и два его поворота влево на 9 и 17 либо на 15 и 23 бита." :
               p0 ? "Повторяется P0 из SM3. XOR объединяет 32-битное слово и его повороты влево на 9 и 17 бит." :
                    "Повторяется P1 из SM3. XOR объединяет 32-битное слово и его повороты влево на 15 и 23 бита.";
    emit(&m, user);
}

/* Identify the public bit masks of RFC 8439 §2.5 in immediate operands.
 * A constant only counts if an AND actually consumes it. */
static void crypto_poly1305(CryptoInsn *ops, size_t count, CryptoEmit emit, void *user)
{
    static const struct {
        unsigned width, n;
        uint64_t masks[5];
        const char *layout;
    } rules[] = {
        {64, 2, {UINT64_C(0x0ffffffc0fffffff), UINT64_C(0x0ffffffc0ffffffc)}, "2 × 64"},
        {64, 3, {UINT64_C(0xffc0fffffff), UINT64_C(0xfffffc0ffff), UINT64_C(0xffffffc0f)}, "44 + 44 + 42"},
        {32, 4, {0x0fffffff, 0x0ffffffc, 0x0ffffffc, 0x0ffffffc}, "4 × 32"},
        {32, 5, {0x3ffffff, 0x3ffff03, 0x3ffc0ff, 0x3f03fff, 0xfffff}, "5 × 26"}
    };
    for (size_t r = 0; r < G_N_ELEMENTS(rules); r++) {
        unsigned matched = 0;
        CryptoMatch m = { .id = "POLY1305.MASKS", .algorithm = "Poly1305", .level = CRYPTO_STRONG };
        for (size_t i = 0; i < count; i++) {
            CryptoInsn *op = &ops[i];
            if (op->op != OP_AND || op->vector || op->width != rules[r].width || op->and_not) continue;
            CryptoInsn *sources[] = { op, op->a, op->b };
            bool accepted = false;
            for (unsigned j = 0; j < G_N_ELEMENTS(sources) && !accepted; j++) {
                CryptoInsn *src = sources[j];
                if (!src || !src->has_constant || (j && !src->immediate_move)) continue;
                for (unsigned k = 0; k < rules[r].n; k++) {
                    if ((matched & (1u << k)) || src->constant != rules[r].masks[k]) continue;
                    matched |= 1u << k;
                    crypto_evidence(&m, src);
                    crypto_evidence(&m, op);
                    accepted = true;
                    break;
                }
            }
            if (matched == (1u << rules[r].n) - 1) {
                char reason[448];
                g_snprintf(reason, sizeof(reason), "Совпал полный набор из %u масок Poly1305 "
                           "(RFC 8439, §2.5) для разбиения %s бит. Каждая константа участвует в AND. "
                           "Проверены только операнды инструкций.", rules[r].n, rules[r].layout);
                m.reason = reason;
                emit(&m, user);
                return;
            }
        }
    }
}

/* SM4 linear transform. Track contributions within a bounded XOR tree.
 * Each matching rotation must derive from the same word and feed this XOR. */
static void crypto_sm4(CryptoInsn *ops, size_t count, CryptoEmit emit, void *user)
{
    for (size_t i = 0; i < count; i++) {
        CryptoInsn *first = &ops[i];
        if (first->op != OP_ROL || first->width != 32 || !first->a || first->covered ||
            (first->amount != 2 && first->amount != 10 &&
             first->amount != 18 && first->amount != 24)) continue;
        unsigned angles = 0;
        CryptoMatch m = { .id = "SM4.LINEAR", .algorithm = "SM4", .level = CRYPTO_STRONG,
            .reason = "В линейном преобразовании SM4 слово объединяется по XOR со своими "
                      "32-битными поворотами влево на 2, 10, 18 и 24 бита." };
        /* Track which XOR terms actually contribute. Cancellation and
         * unrelated arithmetic must not complete the transform. */
        enum { WINDOW = 24 };
        unsigned terms[WINDOW] = {0};
        size_t start = i > 8 ? i - 8 : 0;
        size_t end = MIN(count, start + WINDOW);
        for (size_t j = start; j < end; j++) {
            CryptoInsn *op = &ops[j];
            if (op->op == OP_ROL && op->width == 32 && op->a == first->a &&
                op->amount >= 2 && op->amount <= 24) {
                unsigned bit = op->amount == 2 ? 2 : op->amount == 10 ? 4 :
                               op->amount == 18 ? 8 : op->amount == 24 ? 16 : 0;
                if (bit) {
                    terms[j-start] = bit;
                    angles |= bit;
                    crypto_evidence(&m, op);
                }
            } else if (op->op == OP_XOR && op->width == 32) {
                CryptoInsn *parts[] = {op->a, op->b};
                for (unsigned k = 0; k < 2; k++) {
                    if (parts[k] == first->a) terms[j-start] ^= 1;
                    else if (parts[k] && parts[k]->text && parts[k] >= &ops[start] && parts[k] < op)
                        terms[j-start] ^= terms[parts[k] - &ops[start]];
                }
                if (terms[j-start]) crypto_evidence(&m, op);
                if (angles == 30 && terms[j-start] == 31) {
                    emit(&m, user);
                    return;
                }
            }
        }
    }
}

static CryptoInsn *crypto_other_xor(CryptoInsn *op, CryptoInsn *term)
{
    if (!op || op->op != OP_XOR || !term) return NULL;
    return op->a == term ? op->b : op->b == term ? op->a : NULL;
}

/* Packed 32-bit MixColumns. Match the four independent columns and the
 * actual path from each source word through the byte-wise doubling masks
 * and rotations. The three constants alone are not sufficient. */
static void crypto_aes_columns(CryptoInsn *ops, size_t count, CryptoLevel minimum,
                               CryptoEmit emit, void *user)
{
    if (count < 28) return;
    CryptoMatch m = { .id = "AES.MIX32", .algorithm = "AES" };
    CryptoInsn *words[4];
    unsigned columns = 0;
    for (size_t i = 0; i < count && columns < 4; i++) {
        CryptoInsn *end = &ops[i];
        if (end->op != OP_XOR || end->width != 32 || end->vector) continue;
        CryptoInsn *r24 = end->b && end->b->op == OP_ROL ? end->b : end->a;
        if (!r24 || r24->op != OP_ROL || r24->amount != 24 || r24->width != 32) continue;
        CryptoInsn *r16 = r24->a;
        if (!r16 || r16->op != OP_ROL || r16->amount != 16 || r16->width != 32 || !r16->a) continue;
        CryptoInsn *word = r16->a;
        CryptoInsn *prev = crypto_other_xor(end, r24);
        CryptoInsn *combined = crypto_other_xor(prev, r16);
        if (!combined || combined->op != OP_XOR || !combined->a || !combined->b) continue;
        CryptoInsn *turn = combined->a->op == OP_ROL ? combined->a : combined->b;
        CryptoInsn *twice = crypto_other_xor(combined, turn);
        if (turn->op != OP_ROL || turn->amount != 24 || turn->width != 32 ||
            crypto_other_xor(turn->a, word) != twice || !twice || twice->op != OP_XOR ||
            !twice->a || !twice->b) continue;
        CryptoInsn *lo = twice->a->constant == 0xfefefefe ? twice->a : twice->b;
        CryptoInsn *hi = crypto_other_xor(twice, lo);
        if (!hi || hi->op != OP_AND || lo->op != OP_AND || !lo->a || !hi->a ||
            lo->constant != 0xfefefefe || hi->constant != 0x1b1b1b1b) continue;
        CryptoInsn *dbl = lo->a, *diff = hi->a;
        if (dbl->a != word || !((dbl->op == OP_ADD && dbl->b == word) ||
            (dbl->op == OP_SHL && dbl->amount == 1)) ||
            diff->op != OP_SUB || !diff->a || !diff->b || diff->b->op != OP_SHR ||
            diff->b->amount != 7 || diff->b->a != diff->a) continue;
        CryptoInsn *top = diff->a;
        if (top->op != OP_AND || (top->a != word && top->b != word)) continue;
        CryptoInsn *mask = top->a == word ? top->b : top->a;
        if (!mask) mask = top;
        if ((mask != top && !mask->immediate_move) || mask->constant != 0x80808080) continue;
        bool duplicate = false;
        for (unsigned k = 0; k < columns; k++) duplicate |= words[k] == word;
        if (duplicate) continue;
        words[columns++] = word;
        CryptoInsn *path[] = {mask, top, diff->b, diff, dbl, lo, hi, twice, turn->a, turn,
                              combined, r16, prev, r24, end};
        for (size_t k = 0; k < G_N_ELEMENTS(path); k++) crypto_evidence(&m, path[k]);
    }
    if (columns < 2) return;
    m.level = columns == 4 ? CRYPTO_STRONG : CRYPTO_PARTIAL;
    if (m.level < minimum) return;
    char reason[512];
    g_snprintf(reason, sizeof(reason), "Совпало столбцов MixColumns из AES (FIPS 197, §5.1.3) — %u из 4. "
               "В каждом видны маски 0x80808080, 0xfefefefe и 0x1b1b1b1b при удвоении байтов, "
               "затем XOR и повороты 32-битных слов на 16 и 24 бита влево.", columns);
    m.reason = reason;
    emit(&m, user);
}

/* Four independently indexed 256-word tables with a common base. Require
 * four output words, each assembled by a load and three XORs at the same
 * four displacements. Reject ordinary CRC tables and unrelated loads. */
static void crypto_table_aes(CryptoInsn *ops, size_t count, CryptoEmit emit, void *user)
{
    CryptoMatch m = { .id = "AES.TABLE4", .algorithm = "AES", .level = CRYPTO_PARTIAL,
        .reason = "Четыре 32-битных результата собраны из четырёх таблиц с шагом 1024 байта. "
                  "Для каждого видны загрузка и три XOR. Это похоже на табличный раунд AES. "
                  "Содержимое таблиц не проверялось." };
    int base = -1, dest = -1;
    unsigned outputs = 0;
    uint64_t first = 0;
    for (size_t j = 0; j < count; j++) {
        CryptoInsn *op = ops + j;
        if (!op->table_lookup) continue;
        unsigned lane = m.count % 4;
        if (!lane && !op->table_xor && !(outputs & (1U << op->table_dest))) {
            if (!m.count) { base = op->table_base; first = op->table_offset; }
            dest = op->table_dest;
            outputs |= 1U << dest;
        } else if (!lane || !op->table_xor || dest != op->table_dest) return;
        if (op->table_base != base || op->table_offset != first + lane * 1024) return;
        crypto_evidence(&m, op);
        if (m.count == 16) { emit(&m, user); return; }
    }
}

/* Two vector layouts. These identify structure, not the contents of any
 * guest tables, so neither rule is assigned the hardware confidence. */
static void crypto_vector_aes(CryptoInsn *ops, size_t count, CryptoEmit emit, void *user)
{
    CryptoInsn *mask = NULL;
    CryptoMatch planes = { .id = "AES.BITSLICE", .algorithm = "AES", .level = CRYPTO_PARTIAL,
        .reason = "Одна маска PSHUFB переставляет байты в восьми независимых результатах XOR. "
                  "Затем идёт сеть из XOR и AND. Такая структура характерна для битового представления AES." };
    unsigned xors = 0, ands = 0, layers = 0, shuffles = 0;
    CryptoInsn *inputs[8];
    for (size_t i = 0; i < count; i++) {
        CryptoInsn *op = &ops[i];
        if (!op->vector) continue;
        if (op->op == OP_SHUFFLE) shuffles++;
        if (layers < 8 && op->op == OP_SHUFFLE && op->a && op->a->op == OP_XOR && op->b) {
            if (mask && op->b != mask) continue;
            bool shared = false;
            for (unsigned j = 0; j < layers; j++) shared |= inputs[j] == op->a;
            if (shared) continue;
            mask = op->b;
            inputs[layers++] = op->a;
            crypto_evidence(&planes, op->a);
            crypto_evidence(&planes, op);
        } else if (layers == 8) {
            if (op->op == OP_XOR && ++xors <= 24) crypto_evidence(&planes, op);
            if (op->op == OP_AND && ++ands <= 6) crypto_evidence(&planes, op);
            if (xors >= 24 && ands >= 6) { emit(&planes, user); return; }
        }
    }
    if (shuffles < 10) return;
    /* Nibble split followed by a network of dependent byte permutations.
     * Each new XOR output acts as a later PSHUFB control. */
    for (size_t i = 0; i < count; i++) {
        CryptoInsn *hi = &ops[i];
        if (!hi->vector || hi->op != OP_SHR || hi->amount != 4 ||
            !hi->a || !hi->a->and_not || hi->a->op != OP_AND || !hi->a->a || !hi->a->b) continue;
        CryptoMatch m = { .id = "AES.VPERM", .algorithm = "AES", .level = CRYPTO_PARTIAL,
            .reason = "Две маски и сдвиг на 4 бита разделяют байты на полубайты. "
                      "После этого результаты XOR управляют повторными PSHUFB. "
                      "Структура похожа на реализацию AES через векторные перестановки." };
        crypto_evidence(&m, hi->a);
        crypto_evidence(&m, hi);
        unsigned dependent = 0, lookups = 0;
        bool split = false;
        for (size_t j = i + 1; j < MIN(count, i + 22); j++) {
            CryptoInsn *op = &ops[j];
            if (op->op == OP_AND && !op->and_not && op->a && op->b &&
                ((op->a == hi->a->a && op->b == hi->a->b) || (op->a == hi->a->b && op->b == hi->a->a))) {
                split = true;
                crypto_evidence(&m, op);
            } else if (split && op->op == OP_SHUFFLE && op->b) {
                lookups++;
                if (op->b->op == OP_XOR && op->b->text && op->b->pc > hi->pc) {
                    dependent++;
                    crypto_evidence(&m, op->b);
                }
                crypto_evidence(&m, op);
            }
            if (lookups >= 5 && dependent >= 3) { emit(&m, user); return; }
        }
    }
}

/* Software SHA-1 rotates the same state word by 5 and 30 bits in
 * adjacent steps. Compare shared input nodes, not just shift counts. */
static void crypto_sha1_pairs(CryptoInsn *ops, size_t count, CryptoEmit emit, void *user)
{
    CryptoMatch m = { .id = "SHA1.PAIRS", .algorithm = "SHA-1", .level = CRYPTO_PARTIAL,
        .reason = "Нашлись четыре разные пары поворотов одного 32-битного слова на 5 и 30 бит влево. "
                  "Каждый результат поворота на 5 бит участвует в сложении. Признак шагов SHA-1." };
    CryptoInsn *seen[4];
    unsigned pairs = 0;
    for (size_t i = 0; i < count; i++) {
        CryptoInsn *rot = &ops[i];
        if (rot->op != OP_ROL || rot->vector || rot->width != 32 || rot->amount != 5 || !rot->a) continue;
        bool duplicate = false;
        for (unsigned j = 0; j < pairs; j++) duplicate |= seen[j] == rot->a;
        if (duplicate) continue;
        CryptoInsn *other = NULL, *add = NULL;
        for (size_t j = i > 24 ? i - 24 : 0; j < MIN(count, i + 32); j++) {
            CryptoInsn *op = &ops[j];
            if (op->op == OP_ROL && op->amount == 30 && op->width == 32 && op->a == rot->a) other = op;
            if (op->op == OP_ADD && op->width == 32 && (op->a == rot || op->b == rot)) add = op;
        }
        if (!other || !add) continue;
        crypto_evidence(&m, rot);
        crypto_evidence(&m, other);
        crypto_evidence(&m, add);
        seen[pairs++] = rot->a;
        if (pairs == 4) { emit(&m, user); return; }
    }
}

/* These aggregate rules deliberately require multiple independent signals.
 * They are weaker than a matched data-flow graph and stay in 'partial'. */
static void crypto_aggregate(CryptoInsn *ops, size_t count, CryptoEmit emit, void *user)
{
    /* The table is built only when the profiler first needs it. */
    static gsize ready;
    static uint32_t md5_constants[64];
    if (g_once_init_enter(&ready)) {
        for (unsigned j = 0; j < G_N_ELEMENTS(md5_constants); j++)
            md5_constants[j] = (uint32_t)(fabs(sin((double)j + 1)) * 0x1p32);
        g_once_init_leave(&ready, 1);
    }
    static const uint32_t sha1_K[] = { 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6 };
    static const unsigned md5_rot[] = {7,12,17,22, 5,9,14,20, 4,11,16,23, 6,10,15,21};
    static const unsigned rho[] = {
        1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14
    };
    CryptoMatch md5 = { .id = "MD5.STEPS", .algorithm = "MD5", .level = CRYPTO_PARTIAL };
    CryptoMatch sha1 = { .id = "SHA1.STEPS", .algorithm = "SHA-1", .level = CRYPTO_PARTIAL };
    CryptoMatch keccak = { .id = "KECCAK.RHO64", .algorithm = "Keccak / SHA-3", .level = CRYPTO_PARTIAL };
    unsigned md5_run = 0, pending = 0, last = 0, sha_constants = 0, rol5 = 0, rol30 = 0;
    unsigned xor64 = 0, and64 = 0, other64 = 0;
    uint64_t rho_allowed = 0, seen = 0;
    for (size_t j = 0; j < G_N_ELEMENTS(rho); j++) rho_allowed |= UINT64_C(1) << rho[j];
    for (size_t i = 0; i < count; i++) {
        CryptoInsn *op = &ops[i];
        if (op->width == 64 || (op->vector && (op->op == OP_XOR || op->op == OP_AND))) {
            if (op->op == OP_ROL && op->amount) {
                uint64_t angle = UINT64_C(1) << op->amount;
                if (!(angle & rho_allowed)) other64++;
                else if (!(seen & angle)) {
                    seen |= angle;
                    crypto_evidence(&keccak, op);
                }
            } else if (op->op == OP_XOR) {
                if (++xor64 <= 12) crypto_evidence(&keccak, op);
            } else if (op->op == OP_AND) {
                if (++and64 <= 4) crypto_evidence(&keccak, op);
            }
            continue;
        }
        if (op->width != 32) continue;
        if (op->has_constant && op->constant >= 0x01000000U) {
            for (unsigned j = 0; j < G_N_ELEMENTS(sha1_K); j++) {
                if (op->constant == sha1_K[j]) {
                    if (++sha_constants <= 4) crypto_evidence(&sha1, op);
                    break;
                }
            }
            /* RFC 1321 T[i] is derived from sin(i). No guest data tables
             * are searched. Compare only decoded immediate operands. */
            for (unsigned j = 1; j <= 64 && md5_run < 4; j++) {
                if (op->constant != md5_constants[j-1]) continue;
                if (pending || last + 1 != j) { md5_run = md5.count = 0; }
                pending = j;
                crypto_evidence(&md5, op);
                break;
            }
        }
        if (op->op != OP_ROL) continue;
        if (op->amount == 5 && ++rol5 <= 4) crypto_evidence(&sha1, op);
        if (op->amount == 30 && ++rol30 <= 4) crypto_evidence(&sha1, op);
        if (pending && op->amount == md5_rot[((pending-1)/16)*4 + (pending-1)%4]) {
            crypto_evidence(&md5, op);
            last = pending;
            pending = 0;
            md5_run++;
        }
    }
    if (md5_run >= 4) {
        md5.reason = "В одном блоке совпали четыре последовательные константы T[i] из RFC 1321 "
                     "и соответствующие им повороты 32-битных слов.";
        emit(&md5, user);
    }
    if (sha_constants >= 3 && rol5 >= 3 && rol30 >= 3) {
        sha1.reason = "В блоке не менее трёх вхождений констант SHA-1 (FIPS 180-4) "
                      "и по три поворота 32-битных слов влево на 5 и на 30 бит.";
        emit(&sha1, user);
    } else if (rol5 >= 4 && rol30 >= 4) crypto_sha1_pairs(ops, count, emit, user);
    unsigned distinct = (unsigned)__builtin_popcountll(seen);
    if (distinct >= 10 && other64 <= 2 && xor64 >= 12 && and64 >= 3) {
        char reason[448];
        g_snprintf(reason, sizeof(reason), "Совпали %u из 24 разных ненулевых поворотов ρ в Keccak-f[1600]. "
                   "В блоке также есть как минимум 12 XOR и 3 AND/ANDN над регистрами общего назначения или SIMD. "
                   "Эта перестановка общая для SHA-3 и SHAKE.", distinct);
        keccak.reason = reason;
        emit(&keccak, user);
    }
}

static void crypto_software(CryptoInsn *ops, size_t count, CryptoLevel minimum, bool spills,
                            CryptoEmit emit, void *user)
{
    if (minimum == CRYPTO_EXACT) return;
    CryptoInsn inputs[CRYPTO_REGISTERS] = {0};
    CryptoInsn *regs[CRYPTO_REGISTERS + CRYPTO_SPILLS];
    CryptoFrame frame;
    frame.used = frame.reloads = 0;
    for (unsigned r = 0; r < CRYPTO_REGISTERS; r++) regs[r] = &inputs[r];
    for (size_t i = 0; i < count; i++) crypto_decode(&ops[i], regs, spills ? &frame : NULL);
    crypto_mixes(ops, count, minimum, emit, user);
    crypto_salsa(ops, count, minimum, emit, user);
    crypto_sm3(ops, count, minimum, emit, user);
    crypto_sm4(ops, count, emit, user);
    crypto_poly1305(ops, count, emit, user);
    crypto_aes_columns(ops, count, minimum, emit, user);
    for (size_t i = 0; i < count; i++) {
        crypto_sha2(&ops[i], emit, user);
        crypto_ghash(&ops[i], emit, user);
    }
    if (minimum <= CRYPTO_PARTIAL) {
        crypto_aggregate(ops, count, emit, user);
        crypto_table_aes(ops, count, emit, user);
        crypto_vector_aes(ops, count, emit, user);
    }
}

#endif
