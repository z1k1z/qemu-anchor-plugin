#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <glib.h>
#include <qemu-plugin.h>

enum {
    MAX_ANCHORS         = 32,
    MAX_SIG_LEN         = 128,
    MAX_EXPR_DEPTH      = 64,
    MAX_PEB_MODULES     = 256,
    STACK_TB_INSNS      = 256,
    SOCK_TIMEOUT_MS     = 50,
    CHUNK_SIZE          = (1 << 20),
    SUBCHUNK_SIZE       = (1 << 16),
    PAGE_SIZE_FALLBACK  = 4096,
    MAX_ZERO_HOLE_LEN   = (16 << 20),
    MAX_PE_IMAGE_SIZE   = (512 << 20),
    MAX_RECORDED_HOLES  = 16,
    MAX_WRITER_QUEUE    = 4,
    DEFAULT_PEB_TTL_US  = 1000000
};

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

typedef enum {
    MODE_RAW = 0,
    MODE_PE  = 1
} DumpMode;

typedef struct {
    struct qemu_plugin_register *handle;
    char *name;
    uint64_t mask;
    int shift;
} RegEntry;

typedef struct Expr Expr;

typedef struct {
    size_t off;
    size_t len;
} ZeroHoleDesc;

typedef struct {
    size_t dumped_len;
    size_t holes_count;
    size_t holes_bytes;
    ZeroHoleDesc holes[MAX_RECORDED_HOLES];
    uint64_t xxh64;
    char *sha256;
    char *dedup_of;
    double entropy;
    uint8_t *data;
    char *dedup_key;
} DumpResult;

typedef struct {
    char *filepath;
    uint8_t *data;
    size_t len;
    char *dedup_key;
    GString *json;
    bool notify;
} WriteJob;

typedef struct {
    char *basename;
    bool pending;
} DumpEntry;

typedef struct {
    int id;

    bool use_sig;
    uint8_t sig[MAX_SIG_LEN];
    uint8_t mask[MAX_SIG_LEN];
    size_t sig_len;

    bool use_va;
    uint64_t target_va;

    bool user_only;

    DumpMode mode;
    char *dumpva_expr;
    char *dumplen_expr;
    char *cond_expr;
    Expr *dumpva;
    Expr *dumplen;
    Expr *condition;
    bool dump_regs;
    bool pause_on_hit;
    bool exit_on_hit;

    uint64_t max_count;
    uint64_t every_n;
    bool every_per_vcpu;
    double after_sec;

    uint64_t match_attempt;
    struct qemu_plugin_scoreboard *vcpu_attempt;
    uint64_t fire_count;
    uint64_t cond_eval_errors;
} AnchorConfig;

typedef struct {
    uint32_t anchor_id;
    uint64_t insn_vaddr;
    uint64_t tb_vaddr;
    uint8_t bytes[16];
    size_t size;
    char *disas;
    char *symbol;
} CallsiteData;

typedef struct {
    bool enabled;
    int guest_bits;
    gint64 ttl_us;
    uint64_t teb_peb_off;
    uint64_t peb_ldr_off;
    uint64_t ldr_list_off;
    uint64_t ldr_base_off;
    uint64_t ldr_size_off;
    uint64_t ldr_name_off;
} PebWalkConfig;

typedef struct {
    uint64_t base;
    uint32_t size;
    char *name;
} PebModuleEntry;

static AnchorConfig anchors[MAX_ANCHORS];
static int num_anchors = 0;
static uint32_t active_anchors;
static uint32_t signature_anchors;
static uint32_t by_first_byte[256];
static uint32_t by_address[256];
static bool system_emulation;

_Static_assert(MAX_ANCHORS <= 32, "anchor masks require at most 32 entries");

static PebWalkConfig peb_cfg = {
    .enabled      = true,
    .guest_bits   = 64,
    .ttl_us       = DEFAULT_PEB_TTL_US,
    .teb_peb_off  = 0x60,
    .peb_ldr_off  = 0x18,
    .ldr_list_off = 0x10,
    .ldr_base_off = 0x30,
    .ldr_size_off = 0x40,
    .ldr_name_off = 0x58
};

static char *dump_dir = NULL;
static char *log_path = NULL;
static char *notify_sock_path = NULL;
static FILE *log_fp = NULL;
static GMutex log_mutex;
static gint64 start_us;
static gint sock_err_logged = 0;

static bool dedup_enabled = true;
static bool opt_entropy = false;
static bool opt_sha256 = false;
static bool opt_fsync_every = false;
static bool opt_async_write = true;

static GMutex reg_init_mutex;
static gint regs_initialized = 0;
static GPtrArray *dump_reg_list = NULL;
static GHashTable *reg_by_name = NULL;

static GMutex callsite_mutex;
static GHashTable *callsite_pool = NULL;

static GMutex dedup_mutex;
static GCond dedup_done;
static GHashTable *seen_dumps = NULL;

static GMutex peb_cache_mutex;
static uint64_t peb_cached_cr3 = UINT64_MAX;
static gint64 peb_cached_ts_us = 0;
static GPtrArray *peb_cached_modules = NULL;
static uint64_t peb_walk_total = 0;

static GMutex writer_mutex;
static GCond writer_cond;
static GCond writer_done_cond;
static GQueue writer_queue = G_QUEUE_INIT;
static GThread *writer_thread = NULL;
static gint writer_running = 0;
static gint writer_inflight = 0;

static inline uint64_t rotl64(uint64_t value, unsigned int shift)
{
    return (value << shift) | (value >> (64U - shift));
}

static inline uint64_t xxh64_round(uint64_t acc, uint64_t input)
{
    acc += input * 0xC2B2AE3D27D4EB4FULL;
    acc = rotl64(acc, 31);
    acc *= 0x9E3779B185EBCA87ULL;
    return acc;
}

static inline uint64_t xxh64_merge_round(uint64_t acc, uint64_t val)
{
    val = xxh64_round(0, val);
    acc ^= val;
    acc = acc * 0x9E3779B185EBCA87ULL + 0x85EBCA77C2B2AE63ULL;
    return acc;
}

static uint64_t calc_xxh64(const uint8_t data[], size_t len, uint64_t seed)
{
    const uint64_t p1 = 0x9E3779B185EBCA87ULL;
    const uint64_t p2 = 0xC2B2AE3D27D4EB4FULL;
    const uint64_t p3 = 0x165667B19E3779F9ULL;
    const uint64_t p4 = 0x85EBCA77C2B2AE63ULL;
    const uint64_t p5 = 0x27D4EB2F165667C5ULL;

    size_t pos = 0;
    uint64_t h64 = 0;

    if (len >= 32) {
        size_t limit = len - 32;
        uint64_t v1 = seed + p1 + p2;
        uint64_t v2 = seed + p2;
        uint64_t v3 = seed + 0;
        uint64_t v4 = seed - p1;
        do {
            uint64_t k1, k2, k3, k4;
            memcpy(&k1, data + pos, 8); v1 = xxh64_round(v1, GUINT64_FROM_LE(k1)); pos += 8;
            memcpy(&k2, data + pos, 8); v2 = xxh64_round(v2, GUINT64_FROM_LE(k2)); pos += 8;
            memcpy(&k3, data + pos, 8); v3 = xxh64_round(v3, GUINT64_FROM_LE(k3)); pos += 8;
            memcpy(&k4, data + pos, 8); v4 = xxh64_round(v4, GUINT64_FROM_LE(k4)); pos += 8;
        } while (pos <= limit);

        h64 = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        h64 = xxh64_merge_round(h64, v4);
    } else {
        h64 = seed + p5;
    }

    h64 += (uint64_t)len;

    while (pos + 8 <= len) {
        uint64_t k1;
        memcpy(&k1, data + pos, 8);
        k1 = GUINT64_FROM_LE(k1) * p2;
        k1 = rotl64(k1, 31);
        k1 *= p1;
        h64 ^= k1;
        h64 = rotl64(h64, 27) * p1 + p4;
        pos += 8;
    }

    if (pos + 4 <= len) {
        uint32_t k1;
        memcpy(&k1, data + pos, 4);
        h64 ^= (uint64_t)GUINT32_FROM_LE(k1) * p1;
        h64 = rotl64(h64, 23) * p2 + p3;
        pos += 4;
    }

    while (pos < len) {
        uint64_t byte_val = data[pos];
        h64 ^= byte_val * p5;
        h64 = rotl64(h64, 11) * p1;
        pos++;
    }

    h64 ^= h64 >> 33;
    h64 *= p2;
    h64 ^= h64 >> 29;
    h64 *= p3;
    h64 ^= h64 >> 32;
    return h64;
}

static void append_json_escaped(GString *str, const char *s)
{
    if (!s) return;
    g_autofree char *fixed = g_utf8_validate(s, -1, NULL) ? NULL : g_utf8_make_valid(s, -1);
    if (fixed) s = fixed;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            g_string_append_c(str, '\\');
            g_string_append_c(str, (char)c);
        } else if (c == '\n') {
            g_string_append(str, "\\n");
        } else if (c == '\r') {
            g_string_append(str, "\\r");
        } else if (c == '\t') {
            g_string_append(str, "\\t");
        } else if (c < 0x20 || c == 0x7f) {
            g_string_append_printf(str, "\\u%04x", c);
        } else {
            g_string_append_c(str, (char)c);
        }
    }
}

static void log_json_line(const char *json_str)
{
    static bool reported_error;
    g_mutex_lock(&log_mutex);
    if (log_fp) {
        if ((fputs(json_str, log_fp) == EOF || fputc('\n', log_fp) == EOF || fflush(log_fp)) &&
            !reported_error) {
            fprintf(stderr, "[anchor] Cannot write log %s: %s\n", log_path, strerror(errno));
            reported_error = true;
        }
    } else {
        qemu_plugin_outs(json_str);
        qemu_plugin_outs("\n");
    }
    g_mutex_unlock(&log_mutex);
}

static bool write_buffer_to_file(
    const char *filepath,
    const uint8_t data[],
    size_t len,
    bool do_fsync)
{
    int fd = open(filepath, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t written = 0;
    while (written < len) {
        ssize_t amount = write(fd, data + written, len - written);
        if (amount < 0 && errno == EINTR) continue;
        if (amount <= 0) break;
        written += (size_t)amount;
    }
    bool ok = written == len && (!do_fsync || fsync(fd) == 0);
    if (close(fd) != 0) ok = false;
    if (!ok) {
        unlink(filepath);
    }
    return ok;
}

static void free_dump_entry(gpointer data)
{
    DumpEntry *entry = data;
    g_free(entry->basename);
    g_free(entry);
}

static void notify_external_orchestrator(const char *json_str);

static void finish_dump(WriteJob *job, bool force_sync)
{
    bool ok = write_buffer_to_file(job->filepath, job->data, job->len, force_sync);
    g_free(job->data);
    if (ok) {
        g_string_append_printf(job->json, ",\"dumped_len\":%zu,\"stored\":true,\"dump_path\":\"", job->len);
        append_json_escaped(job->json, job->filepath);
        g_string_append(job->json, "\"}");
    } else {
        g_string_append(job->json, ",\"dumped_len\":0,\"stored\":false,\"dump_error\":\"write_file_failed\"}");
    }
    log_json_line(job->json->str);
    if (job->dedup_key) {
        g_mutex_lock(&dedup_mutex);
        DumpEntry *entry = g_hash_table_lookup(seen_dumps, job->dedup_key);
        if (ok) entry->pending = false;
        else g_hash_table_remove(seen_dumps, job->dedup_key);
        g_cond_broadcast(&dedup_done);
        g_mutex_unlock(&dedup_mutex);
        g_free(job->dedup_key);
    }
    if (job->notify) notify_external_orchestrator(job->json->str);
    g_string_free(job->json, TRUE);
    g_free(job->filepath);
    g_free(job);
}

static gpointer writer_thread_func(gpointer data)
{
    (void)data;
    for (;;) {
        g_mutex_lock(&writer_mutex);
        while (g_queue_is_empty(&writer_queue)) {
            g_cond_wait(&writer_cond, &writer_mutex);
        }
        WriteJob *job = g_queue_pop_head(&writer_queue);
        g_mutex_unlock(&writer_mutex);

        if (!job) break;
        finish_dump(job, false);

        g_mutex_lock(&writer_mutex);
        writer_inflight--;
        if (writer_inflight == 0 && g_queue_is_empty(&writer_queue)) {
            g_cond_broadcast(&writer_done_cond);
        }
        g_mutex_unlock(&writer_mutex);
    }
    return NULL;
}

static void flush_writer_queue(void)
{
    if (!g_atomic_int_get(&writer_running)) return;
    g_mutex_lock(&writer_mutex);
    while (writer_inflight > 0 || !g_queue_is_empty(&writer_queue)) {
        g_cond_wait(&writer_done_cond, &writer_mutex);
    }
    g_mutex_unlock(&writer_mutex);
}

static void submit_dump_write(WriteJob *job, bool force_sync)
{
    if (!g_atomic_int_get(&writer_running) || force_sync) {
        finish_dump(job, force_sync);
        return;
    }

    g_mutex_lock(&writer_mutex);
    if (writer_inflight >= MAX_WRITER_QUEUE) {
        g_mutex_unlock(&writer_mutex);
        finish_dump(job, false);
        return;
    }

    writer_inflight++;
    g_queue_push_tail(&writer_queue, job);
    g_cond_signal(&writer_cond);
    g_mutex_unlock(&writer_mutex);
}

static bool wait_fd_writable(int fd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int ret;
    do {
        ret = poll(&pfd, 1, timeout_ms);
    } while (ret < 0 && errno == EINTR);
    if (ret <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        return false;
    }
    return (pfd.revents & POLLOUT) != 0;
}

static bool wait_fd_readable_or_hup(int fd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int ret;
    do {
        ret = poll(&pfd, 1, timeout_ms);
    } while (ret < 0 && errno == EINTR);
    if (ret <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) {
        return false;
    }
    return (pfd.revents & (POLLIN | POLLHUP)) != 0;
}

static bool send_all_nonblock(int fd, const char *buf, size_t len, int timeout_ms)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_fd_writable(fd, timeout_ms)) {
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

static void notify_external_orchestrator(const char *json_str)
{
    if (!notify_sock_path || notify_sock_path[0] == '\0') {
        return;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, notify_sock_path, strlen(notify_sock_path));

    bool ok = false;
    int res = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (res == 0) {
        ok = true;
    } else if (res < 0 && errno == EINPROGRESS) {
        if (wait_fd_writable(fd, SOCK_TIMEOUT_MS)) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                ok = true;
            }
        }
    }

    if (ok) {
        ok = send_all_nonblock(fd, json_str, strlen(json_str), SOCK_TIMEOUT_MS) &&
             send_all_nonblock(fd, "\n", 1, SOCK_TIMEOUT_MS);
        if (ok && wait_fd_readable_or_hup(fd, SOCK_TIMEOUT_MS)) {
            char ack_buf[16];
            (void)recv(fd, ack_buf, sizeof(ack_buf), 0);
        }
    }

    if (!ok && g_atomic_int_compare_and_exchange(&sock_err_logged, 0, 1)) {
        fprintf(stderr, "[anchor] warn: orchestrator socket %s unreachable\n",
                notify_sock_path);
    }

    close(fd);
}

static bool parse_sig_hex(
    const char *hex,
    uint8_t sig[],
    uint8_t mask[],
    size_t out_len[1])
{
    size_t len = strlen(hex);
    if (len == 0 || (len % 2) != 0 || (len / 2) > MAX_SIG_LEN) {
        fprintf(stderr, "[anchor] sig must be non-empty even-length hex (max %d bytes)\n",
                MAX_SIG_LEN);
        return false;
    }
    size_t bytes = len / 2;
    for (size_t i = 0; i < bytes; i++) {
        char c1 = hex[i * 2];
        char c2 = hex[i * 2 + 1];
        if (c1 == '?' && c2 == '?') {
            sig[i] = 0x00;
            mask[i] = 0x00;
        } else if (c1 == '?' || c2 == '?') {
            fprintf(stderr,
                    "[anchor] wildcard masks in sig=%s must be specified as byte pairs '?" "?'\n",
                    hex);
            return false;
        } else if (isxdigit((unsigned char)c1) && isxdigit((unsigned char)c2)) {
            char buf[3] = { c1, c2, '\0' };
            sig[i] = (uint8_t)strtoul(buf, NULL, 16);
            mask[i] = 0xFF;
        } else {
            return false;
        }
    }
    out_len[0] = bytes;
    return true;
}

static bool should_skip_reg_in_dump(const char *name)
{
    if (g_str_has_prefix(name, "xmm") ||
        g_str_has_prefix(name, "ymm") ||
        g_str_has_prefix(name, "zmm") ||
        g_str_has_prefix(name, "st")  ||
        g_str_has_prefix(name, "mm")) {
        return true;
    }
    const char *skip_exact[] = {
        "rip", "eip", "fctrl", "fstat", "ftag",
        "fiseg", "fioff", "foseg", "fooff", "fop", "mxcsr"
    };
    for (size_t i = 0; i < G_N_ELEMENTS(skip_exact); i++) {
        if (g_strcmp0(name, skip_exact[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void free_reg_entry(gpointer data)
{
    RegEntry *re = (RegEntry *)data;
    if (!re) return;
    g_free(re->name);
    g_free(re);
}

static void add_register_aliases(void);

static void vcpu_init_cb(unsigned int vcpu_index, void *userdata)
{
    (void)vcpu_index;
    (void)userdata;

    if (g_atomic_int_get(&regs_initialized)) {
        return;
    }

    g_mutex_lock(&reg_init_mutex);
    if (!g_atomic_int_get(&regs_initialized)) {
        dump_reg_list = g_ptr_array_new();
        reg_by_name = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, free_reg_entry);

        g_autoptr(GArray) regs = qemu_plugin_get_registers();
        if (regs) {
            for (guint i = 0; i < regs->len; i++) {
                qemu_plugin_reg_descriptor *desc =
                    &g_array_index(regs, qemu_plugin_reg_descriptor, i);
                RegEntry *re = g_new0(RegEntry, 1);
                re->handle = desc->handle;
                re->name = g_ascii_strdown(desc->name, -1);
                re->mask = UINT64_MAX;
                if (g_hash_table_contains(reg_by_name, re->name)) {
                    free_reg_entry(re);
                    continue;
                }
                if (!should_skip_reg_in_dump(re->name)) {
                    g_ptr_array_add(dump_reg_list, re);
                }
                g_hash_table_insert(reg_by_name, re->name, re);
            }
            add_register_aliases();
        }
        g_atomic_int_set(&regs_initialized, 1);
    }
    g_mutex_unlock(&reg_init_mutex);
}

typedef struct {
    const char *alias;
    const char *parent;
    uint64_t mask;
    int shift;
} SubRegMap;

static const SubRegMap x86_subreg_table[] = {
    { "eax",  "rax", 0xFFFFFFFFULL, 0 }, { "ebx",  "rbx", 0xFFFFFFFFULL, 0 },
    { "ecx",  "rcx", 0xFFFFFFFFULL, 0 }, { "edx",  "rdx", 0xFFFFFFFFULL, 0 },
    { "esi",  "rsi", 0xFFFFFFFFULL, 0 }, { "edi",  "rdi", 0xFFFFFFFFULL, 0 },
    { "ebp",  "rbp", 0xFFFFFFFFULL, 0 }, { "esp",  "rsp", 0xFFFFFFFFULL, 0 },
    { "r8d",  "r8",  0xFFFFFFFFULL, 0 }, { "r9d",  "r9",  0xFFFFFFFFULL, 0 },
    { "r10d", "r10", 0xFFFFFFFFULL, 0 }, { "r11d", "r11", 0xFFFFFFFFULL, 0 },
    { "r12d", "r12", 0xFFFFFFFFULL, 0 }, { "r13d", "r13", 0xFFFFFFFFULL, 0 },
    { "r14d", "r14", 0xFFFFFFFFULL, 0 }, { "r15d", "r15", 0xFFFFFFFFULL, 0 },
    { "ax",   "rax", 0xFFFFULL, 0 },     { "bx",   "rbx", 0xFFFFULL, 0 },
    { "cx",   "rcx", 0xFFFFULL, 0 },     { "dx",   "rdx", 0xFFFFULL, 0 },
    { "si",   "rsi", 0xFFFFULL, 0 },     { "di",   "rdi", 0xFFFFULL, 0 },
    { "bp",   "rbp", 0xFFFFULL, 0 },     { "sp",   "rsp", 0xFFFFULL, 0 },
    { "r8w",  "r8",  0xFFFFULL, 0 },     { "r9w",  "r9",  0xFFFFULL, 0 },
    { "r10w", "r10", 0xFFFFULL, 0 },     { "r11w", "r11", 0xFFFFULL, 0 },
    { "r12w", "r12", 0xFFFFULL, 0 },     { "r13w", "r13", 0xFFFFULL, 0 },
    { "r14w", "r14", 0xFFFFULL, 0 },     { "r15w", "r15", 0xFFFFULL, 0 },
    { "al",   "rax", 0xFFULL, 0 },       { "bl",   "rbx", 0xFFULL, 0 },
    { "cl",   "rcx", 0xFFULL, 0 },       { "dl",   "rdx", 0xFFULL, 0 },
    { "sil",  "rsi", 0xFFULL, 0 },       { "dil",  "rdi", 0xFFULL, 0 },
    { "bpl",  "rbp", 0xFFULL, 0 },       { "spl",  "rsp", 0xFFULL, 0 },
    { "r8b",  "r8",  0xFFULL, 0 },       { "r9b",  "r9",  0xFFULL, 0 },
    { "r10b", "r10", 0xFFULL, 0 },       { "r11b", "r11", 0xFFULL, 0 },
    { "r12b", "r12", 0xFFULL, 0 },       { "r13b", "r13", 0xFFULL, 0 },
    { "r14b", "r14", 0xFFULL, 0 },       { "r15b", "r15", 0xFFULL, 0 },
    { "ah",   "rax", 0xFFULL, 8 },       { "bh",   "rbx", 0xFFULL, 8 },
    { "ch",   "rcx", 0xFFULL, 8 },       { "dh",   "rdx", 0xFFULL, 8 },
    { "rflags", "eflags", UINT64_MAX, 0 }
};

static const char *known_full_regs[] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "eip", "ip", "eflags", "rflags",
    "cs", "ds", "es", "fs", "gs", "ss",
    "fs_base", "gs_base", "k_gs_base",
    "es_base", "cs_base", "ss_base", "ds_base",
    "gdtr_base", "gdtr_limit", "idtr_base", "idtr_limit",
    "ldtr", "ldtr_base", "ldtr_limit", "tr", "tr_base", "tr_limit",
    "cr0", "cr2", "cr3", "cr4", "cr8", "efer",
    "dr0", "dr1", "dr2", "dr3", "dr6", "dr7", "pkru"
};

static void add_register_aliases(void)
{
    for (size_t index = 0; index < G_N_ELEMENTS(x86_subreg_table); index++) {
        const SubRegMap *map = &x86_subreg_table[index];
        if (g_hash_table_contains(reg_by_name, map->alias)) continue;
        RegEntry *parent = g_hash_table_lookup(reg_by_name, map->parent);
        if (!parent && map->parent[0] == 'r' && strlen(map->parent) == 3) {
            char fallback[] = { 'e', map->parent[1], map->parent[2], '\0' };
            parent = g_hash_table_lookup(reg_by_name, fallback);
        }
        if (!parent) continue;
        RegEntry *alias = g_new0(RegEntry, 1);
        alias->handle = parent->handle;
        alias->name = g_strdup(map->alias);
        alias->mask = map->mask;
        alias->shift = map->shift;
        g_hash_table_insert(reg_by_name, alias->name, alias);
    }
}

static bool is_known_x86_reg_name(const char *name)
{
    g_autofree char *low = g_ascii_strdown(name, -1);
    for (size_t i = 0; i < G_N_ELEMENTS(known_full_regs); i++) {
        if (g_strcmp0(low, known_full_regs[i]) == 0) {
            return true;
        }
    }
    for (size_t i = 0; i < G_N_ELEMENTS(x86_subreg_table); i++) {
        if (g_strcmp0(low, x86_subreg_table[i].alias) == 0) {
            return true;
        }
    }
    if (g_atomic_int_get(&regs_initialized) && reg_by_name) {
        if (g_hash_table_contains(reg_by_name, low)) {
            return true;
        }
    }
    return false;
}

static GPrivate scratch_buffer = G_PRIVATE_INIT((GDestroyNotify)g_byte_array_unref);

static GByteArray *get_scratch_buffer(void)
{
    GByteArray *buf = g_private_get(&scratch_buffer);
    if (!buf) {
        buf = g_byte_array_sized_new(16);
        g_private_set(&scratch_buffer, buf);
    }
    g_byte_array_set_size(buf, 0);
    return buf;
}

static bool read_reg_entry_u64(const RegEntry *entry, uint64_t *result)
{
    GByteArray *buf = get_scratch_buffer();
    if (!qemu_plugin_read_register(entry->handle, buf) || !buf->len || buf->len > 8) {
        return false;
    }
    uint64_t value = 0;
    memcpy(&value, buf->data, buf->len);
    *result = (GUINT64_FROM_LE(value) >> entry->shift) & entry->mask;
    return true;
}

static bool read_reg_u64(const char *name, uint64_t val_out[1])
{
    if (!g_atomic_int_get(&regs_initialized)) return false;
    RegEntry *entry = g_hash_table_lookup(reg_by_name, name);
    return entry && read_reg_entry_u64(entry, val_out);
}

static bool is_wrapped_in_brackets(const char *s, size_t len, char open_c, char close_c)
{
    if (len < 2 || s[0] != open_c || s[len - 1] != close_c) {
        return false;
    }
    int depth = 0;
    for (size_t i = 0; i < len - 1; i++) {
        if (s[i] == open_c) depth++;
        else if (s[i] == close_c) {
            depth--;
            if (depth == 0) return false;
        }
    }
    return depth == 1;
}

static bool has_balanced_brackets(const char *s, size_t len)
{
    int paren = 0, bracket = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '(') paren++;
        else if (s[i] == ')') { if (--paren < 0) return false; }
        else if (s[i] == '[') bracket++;
        else if (s[i] == ']') { if (--bracket < 0) return false; }
    }
    return paren == 0 && bracket == 0;
}

static size_t match_deref_func_prefix(const char *token, size_t len, size_t deref_size_out[1])
{
    deref_size_out[0] = 0;
    size_t pfx_len = 0;
    if (g_str_has_prefix(token, "u8(")) {
        deref_size_out[0] = 1;
        pfx_len = 2;
    } else if (g_str_has_prefix(token, "u16(")) {
        deref_size_out[0] = 2;
        pfx_len = 3;
    } else if (g_str_has_prefix(token, "u32(")) {
        deref_size_out[0] = 4;
        pfx_len = 3;
    } else if (g_str_has_prefix(token, "u64(")) {
        deref_size_out[0] = 8;
        pfx_len = 3;
    }
    if (pfx_len > 0 && is_wrapped_in_brackets(token + pfx_len, len - pfx_len, '(', ')')) {
        return pfx_len + 1;
    }
    deref_size_out[0] = 0;
    return 0;
}

typedef enum {
    EX_LITERAL, EX_IP, EX_REG, EX_LOAD, EX_NEG, EX_INVERT, EX_NOT,
    EX_ADD, EX_SUB, EX_AND, EX_XOR, EX_OR,
    EX_EQ, EX_NE, EX_LT, EX_LE, EX_GT, EX_GE, EX_ALL, EX_ANY
} ExprOp;

struct Expr {
    ExprOp op;
    uint64_t value;
    char *reg;
    Expr *left;
    Expr *right;
};

static void free_expr(Expr *expr)
{
    if (!expr) return;
    free_expr(expr->left);
    free_expr(expr->right);
    g_free(expr->reg);
    g_free(expr);
}

typedef struct {
    const char *error;
    bool mixed_ops;
    bool negative_cmp;
} ParseInfo;

typedef struct {
    const char *token;
    ExprOp op;
    int precedence;
} BinaryOp;

static const BinaryOp binary_ops[] = {
    { "||", EX_ANY, 1 }, { "&&", EX_ALL, 2 },
    { "==", EX_EQ, 3 }, { "!=", EX_NE, 3 }, { "<=", EX_LE, 3 },
    { ">=", EX_GE, 3 }, { "<", EX_LT, 3 }, { ">", EX_GT, 3 },
    { "|", EX_OR, 4 }, { "^", EX_XOR, 5 }, { "&", EX_AND, 6 },
    { "+", EX_ADD, 7 }, { "-", EX_SUB, 7 }
};

static Expr *parse_expr(char *text, bool condition, unsigned depth, ParseInfo *info)
{
    if (depth > MAX_EXPR_DEPTH) {
        info->error = "expression exceeds maximum recursion depth";
        return NULL;
    }
    text = g_strstrip(text);
    size_t len = strlen(text);
    if (!len || !has_balanced_brackets(text, len)) {
        info->error = len ? "unbalanced brackets" : "empty operand";
        return NULL;
    }

    const BinaryOp *split = NULL;
    char *separator = NULL;
    int nesting = 0;
    bool additive = false, bitwise = false;
    for (char *cursor = text; *cursor; cursor++) {
        if (*cursor == '(' || *cursor == '[') nesting++;
        else if (*cursor == ')' || *cursor == ']') nesting--;
        if (nesting || !strchr("|&^+-!=<>", *cursor)) continue;
        if (*cursor == '-') {
            char *prev = cursor;
            while (prev > text && g_ascii_isspace(prev[-1])) prev--;
            if (prev == text || strchr("+-&|^~!=<>", prev[-1])) continue;
        }
        for (size_t index = 0; index < G_N_ELEMENTS(binary_ops); index++) {
            const BinaryOp *op = &binary_ops[index];
            if (!g_str_has_prefix(cursor, op->token)) continue;
            if (!condition && op->precedence <= 3) {
                info->error = "logical operators and comparisons require cond";
                return NULL;
            }
            if (!split || op->precedence < split->precedence ||
                (op->precedence == split->precedence && op->precedence > 3)) {
                split = op;
                separator = cursor;
            }
            additive |= op->precedence == 7;
            bitwise |= op->precedence >= 4 && op->precedence <= 6;
            if (op->token[1]) cursor++;
            break;
        }
    }

    if (!split && (is_wrapped_in_brackets(text, len, '(', ')') ||
                   is_wrapped_in_brackets(text, len, '[', ']'))) {
        text[len - 1] = '\0';
        return parse_expr(text + 1, condition && text[0] == '(', depth + 1, info);
    }
    Expr *node = g_new0(Expr, 1);
    if (condition && text[0] == '!' && text[1] != '=' && (!split || split->precedence > 2)) {
        node->op = EX_NOT;
        node->left = parse_expr(text + 1, true, depth + 1, info);
        if (!node->left) goto fail;
    } else if (split) {
        *separator = '\0';
        char *right = separator + strlen(split->token);
        bool logical = split->op == EX_ANY || split->op == EX_ALL;
        if (split->precedence > 3 && additive && bitwise) info->mixed_ops = true;
        node->op = split->op;
        node->left = parse_expr(text, logical, depth + 1, info);
        if (!node->left) goto fail;
        node->right = parse_expr(right, logical, depth + 1, info);
        if (!node->right) goto fail;
        if (split->precedence == 3 && (node->left->op == EX_NEG || node->right->op == EX_NEG)) {
            info->negative_cmp = true;
        }
    } else if (text[0] == '-' || text[0] == '~') {
        node->op = text[0] == '-' ? EX_NEG : EX_INVERT;
        node->left = parse_expr(text + 1, false, depth + 1, info);
        if (!node->left) goto fail;
    } else if (g_ascii_isdigit(text[0])) {
        char *end = NULL;
        errno = 0;
        node->op = EX_LITERAL;
        node->value = g_ascii_strtoull(text, &end, 0);
        if (errno || *end) {
            info->error = "invalid numeric literal";
            goto fail;
        }
    } else {
        size_t width = 0;
        size_t offset = match_deref_func_prefix(text, len, &width);
        if (offset) {
            text[len - 1] = '\0';
            node->op = EX_LOAD;
            node->value = width;
            node->left = parse_expr(text + offset, false, depth + 1, info);
            if (!node->left) goto fail;
        } else if (!is_known_x86_reg_name(text)) {
            info->error = "unknown register or invalid token";
            goto fail;
        } else if (!g_ascii_strcasecmp(text, "rip") || !g_ascii_strcasecmp(text, "eip") ||
                   !g_ascii_strcasecmp(text, "ip")) {
            node->op = EX_IP;
            node->value = len == 2 ? UINT16_MAX : g_ascii_tolower(text[0]) == 'e' ? UINT32_MAX : UINT64_MAX;
        } else {
            node->op = EX_REG;
            node->reg = g_ascii_strdown(text, -1);
        }
    }
    return node;

fail:
    free_expr(node);
    return NULL;
}

static bool compile_expr(int anchor_id, const char *key, const char *text, Expr **result)
{
    if (!text) return true;
    ParseInfo info = { 0 };
    g_autofree char *copy = g_strdup(text);
    *result = parse_expr(copy, strcmp(key, "cond") == 0, 0, &info);
    if (!*result) {
        fprintf(stderr, "[anchor] Anchor #%d invalid %s='%s': %s\n", anchor_id, key, text, info.error);
        return false;
    }
    if (info.negative_cmp) {
        fprintf(stderr, "[anchor] warn: anchor #%d cond='%s': compare is unsigned u64\n", anchor_id, text);
    }
    if (info.mixed_ops) {
        fprintf(stderr, "[anchor] warn: anchor #%d %s='%s': +/- bind tighter than &|^, add parens\n",
                anchor_id, key, text);
    }
    return true;
}

static bool read_guest_value(uint64_t addr, size_t width, uint64_t *result)
{
    GByteArray *buf = get_scratch_buffer();
    if (addr > UINT64_MAX - (width - 1) || !qemu_plugin_read_memory_vaddr(addr, buf, width) ||
        buf->len < width) return false;
    uint64_t value = 0;
    memcpy(&value, buf->data, width);
    *result = GUINT64_FROM_LE(value);
    return true;
}

static bool eval_expr(const Expr *expr, uint64_t rip, uint64_t *result)
{
    if (expr->op == EX_LITERAL) { *result = expr->value; return true; }
    if (expr->op == EX_IP) { *result = rip & expr->value; return true; }
    if (expr->op == EX_REG) return read_reg_u64(expr->reg, result);

    uint64_t left = 0, right = 0;
    bool valid = eval_expr(expr->left, rip, &left);
    if (expr->op == EX_ANY) {
        if (valid && left) { *result = 1; return true; }
        if (!eval_expr(expr->right, rip, &right)) return false;
        *result = right != 0;
        return valid || right != 0;
    }
    if (!valid) return false;
    if (expr->op == EX_ALL && !left) { *result = 0; return true; }
    if (expr->right && !eval_expr(expr->right, rip, &right)) return false;
    switch (expr->op) {
    case EX_LOAD: return read_guest_value(left, (size_t)expr->value, result);
    case EX_NEG: *result = 0ULL - left; break;
    case EX_INVERT: *result = ~left; break;
    case EX_NOT: *result = !left; break;
    case EX_ADD: *result = left + right; break;
    case EX_SUB: *result = left - right; break;
    case EX_AND: *result = left & right; break;
    case EX_XOR: *result = left ^ right; break;
    case EX_OR: *result = left | right; break;
    case EX_EQ: *result = left == right; break;
    case EX_NE: *result = left != right; break;
    case EX_LT: *result = left < right; break;
    case EX_LE: *result = left <= right; break;
    case EX_GT: *result = left > right; break;
    case EX_GE: *result = left >= right; break;
    case EX_ALL: *result = right != 0; break;
    default: return false;
    }
    return true;
}

static void free_peb_module_entry(gpointer data)
{
    PebModuleEntry *m = (PebModuleEntry *)data;
    if (!m) return;
    g_free(m->name);
    g_free(m);
}

static bool is_user_mode(void)
{
    if (!system_emulation) return true;
    uint64_t selector, control;
    return read_reg_u64("cs", &selector) && (selector & 3) == 3 &&
           read_reg_u64("cr0", &control) && (control & 1);
}

static bool is_valid_peb_ptr_bits(uint64_t addr, int bits)
{
    if (addr < 0x1000ULL) {
        return false;
    }
    if (bits == 32) {
        return addr < 0xFFFF0000ULL;
    }
    return (addr >> 47) == 0;
}

static bool read_guest_ptr_bits(uint64_t addr, int bits, uint64_t *result)
{
    return read_guest_value(addr, bits == 32 ? 4 : 8, result);
}

static bool read_guest_u32(uint64_t addr, uint32_t *result)
{
    uint64_t value;
    if (!read_guest_value(addr, 4, &value)) return false;
    *result = (uint32_t)value;
    return true;
}

static const PebModuleEntry *lookup_module_in_array(GPtrArray *mods, uint64_t va)
{
    if (!mods) return NULL;
    for (guint i = 0; i < mods->len; i++) {
        const PebModuleEntry *m = g_ptr_array_index(mods, i);
        if (va >= m->base && va < (m->base + m->size)) {
            return m;
        }
    }
    return NULL;
}

static void walk_peb_from_teb_into(uint64_t teb, int bits, GPtrArray *mods)
{
    if (!is_valid_peb_ptr_bits(teb, bits)) {
        return;
    }

    bool same_bits = (bits == peb_cfg.guest_bits);
    uint64_t teb_peb_off  = same_bits ? peb_cfg.teb_peb_off  : 0x30;
    uint64_t peb_ldr_off  = same_bits ? peb_cfg.peb_ldr_off  : 0x0c;
    uint64_t ldr_list_off = same_bits ? peb_cfg.ldr_list_off : 0x0c;
    uint64_t ldr_base_off = same_bits ? peb_cfg.ldr_base_off : 0x18;
    uint64_t ldr_size_off = same_bits ? peb_cfg.ldr_size_off : 0x20;
    uint64_t ldr_name_off = same_bits ? peb_cfg.ldr_name_off : 0x2c;

    uint64_t peb = 0, ldr = 0;
    if (!read_guest_ptr_bits(teb + teb_peb_off, bits, &peb) || !is_valid_peb_ptr_bits(peb, bits)) {
        return;
    }
    if (!read_guest_ptr_bits(peb + peb_ldr_off, bits, &ldr) || !is_valid_peb_ptr_bits(ldr, bits)) {
        return;
    }

    uint64_t list_head = ldr + ldr_list_off;
    uint64_t flink = 0;
    if (!read_guest_ptr_bits(list_head, bits, &flink) || !is_valid_peb_ptr_bits(flink, bits)) {
        return;
    }

    for (int i = 0; i < MAX_PEB_MODULES && flink != list_head; i++) {
        if (!is_valid_peb_ptr_bits(flink, bits)) {
            break;
        }
        uint64_t entry = flink;
        uint64_t dll_base = 0;
        uint32_t size_of_image = 0;

        if (!read_guest_ptr_bits(entry + ldr_base_off, bits, &dll_base) ||
            !read_guest_u32(entry + ldr_size_off, &size_of_image)) {
            break;
        }

        if (is_valid_peb_ptr_bits(dll_base, bits) &&
            size_of_image > 0 && size_of_image <= (uint32_t)MAX_PE_IMAGE_SIZE &&
            !lookup_module_in_array(mods, dll_base)) {

            uint32_t lengths;
            uint64_t name_buf_ptr = 0;
            size_t buf_ptr_off = (bits == 32) ? 4 : 8;

            if (!read_guest_u32(entry + ldr_name_off, &lengths)) lengths = 0;
            uint16_t name_len = (uint16_t)lengths, max_len = (uint16_t)(lengths >> 16);
            if (name_len > 0 && (name_len % 2) == 0 &&
                max_len >= name_len && name_len <= 512 &&
                read_guest_ptr_bits(entry + ldr_name_off + buf_ptr_off, bits, &name_buf_ptr) &&
                is_valid_peb_ptr_bits(name_buf_ptr, bits)) {

                GByteArray *u16_buf = get_scratch_buffer();
                if (qemu_plugin_read_memory_vaddr(name_buf_ptr, u16_buf, name_len)) {
                    char *utf8 = g_convert((const char *)u16_buf->data, name_len, "UTF-8",
                                           "UTF-16LE", NULL, NULL, NULL);
                    if (utf8 && utf8[0] != '\0') {
                        PebModuleEntry *m = g_new0(PebModuleEntry, 1);
                        m->base = dll_base;
                        m->size = size_of_image;
                        m->name = utf8;
                        g_ptr_array_add(mods, m);
                    } else {
                        g_free(utf8);
                    }
                }
            }
        }

        uint64_t next_flink = 0;
        if (!read_guest_ptr_bits(flink, bits, &next_flink) || next_flink == flink) {
            break;
        }
        flink = next_flink;
    }
}

static GPtrArray *walk_peb(void)
{
    GPtrArray *mods = g_ptr_array_new_with_free_func(free_peb_module_entry);
    if (peb_cfg.guest_bits == 64) {
        uint64_t gs = 0, kgs = 0;
        if (read_reg_u64("gs_base", &gs)) walk_peb_from_teb_into(gs, 64, mods);
        if (mods->len == 0 && read_reg_u64("k_gs_base", &kgs) && kgs != gs) {
            walk_peb_from_teb_into(kgs, 64, mods);
        }
    }
    uint64_t fs;
    if (read_reg_u64("fs_base", &fs)) walk_peb_from_teb_into(fs, 32, mods);
    return mods;
}

static char *resolve_va_via_peb(
    uint64_t target_va,
    uint64_t cr3,
    uint64_t out_base[1],
    uint64_t out_rva[1],
    uint64_t out_walks[1])
{
    if (!peb_cfg.enabled || !is_valid_peb_ptr_bits(target_va, peb_cfg.guest_bits)) {
        return NULL;
    }

    uint64_t cr3_key = cr3 & 0x7FFFFFFFFFFFF000ULL;
    bool cacheable = cr3_key && peb_cfg.ttl_us > 0;
    g_autoptr(GPtrArray) mods = NULL;
    g_mutex_lock(&peb_cache_mutex);
    gint64 now = g_get_monotonic_time();
    if (cacheable && cr3_key == peb_cached_cr3 && now - peb_cached_ts_us < peb_cfg.ttl_us) {
        mods = g_ptr_array_ref(peb_cached_modules);
    }
    *out_walks = mods ? peb_walk_total : ++peb_walk_total;
    g_mutex_unlock(&peb_cache_mutex);

    if (!mods) {
        mods = walk_peb();
        if (cacheable) {
            g_mutex_lock(&peb_cache_mutex);
            if (!peb_cached_modules || now >= peb_cached_ts_us) {
                g_clear_pointer(&peb_cached_modules, g_ptr_array_unref);
                peb_cached_modules = g_ptr_array_ref(mods);
                peb_cached_ts_us = now;
                peb_cached_cr3 = cr3_key;
            }
            g_mutex_unlock(&peb_cache_mutex);
        }
    }
    const PebModuleEntry *hit = lookup_module_in_array(mods, target_va);
    if (!hit) return NULL;
    *out_base = hit->base;
    *out_rva = target_va - hit->base;
    return g_strdup(hit->name);
}

static bool inspect_pe_header(
    uint64_t base_va,
    uint32_t size_of_image[1],
    uint16_t magic[1],
    uint16_t machine[1],
    uint16_t num_sections[1],
    uint16_t subsystem[1])
{
    GByteArray *dos = get_scratch_buffer();
    if (base_va > UINT64_MAX - 0x3f || !qemu_plugin_read_memory_vaddr(base_va, dos, 0x40)) {
        return false;
    }
    if (dos->data[0] != 'M' || dos->data[1] != 'Z') {
        return false;
    }
    uint32_t e_lfanew = 0;
    memcpy(&e_lfanew, dos->data + 0x3c, sizeof(uint32_t));
    e_lfanew = GUINT32_FROM_LE(e_lfanew);
    if (e_lfanew < 0x40 || e_lfanew > 0x100000 || base_va > UINT64_MAX - e_lfanew - 0x5f) {
        return false;
    }

    GByteArray *nth = get_scratch_buffer();
    if (!qemu_plugin_read_memory_vaddr(base_va + e_lfanew, nth, 0x60)) {
        return false;
    }
    if (memcmp(nth->data, "PE\0\0", 4) != 0) {
        return false;
    }

    uint16_t opt_magic = 0;
    memcpy(&opt_magic, nth->data + 0x18, sizeof(uint16_t));
    opt_magic = GUINT16_FROM_LE(opt_magic);
    if (opt_magic != 0x010b && opt_magic != 0x020b) {
        return false;
    }

    magic[0] = opt_magic;
    memcpy(machine, nth->data + 4, sizeof(uint16_t));
    memcpy(num_sections, nth->data + 6, sizeof(uint16_t));
    memcpy(size_of_image, nth->data + 0x50, sizeof(uint32_t));
    memcpy(subsystem, nth->data + 0x5c, sizeof(uint16_t));
    *machine = GUINT16_FROM_LE(*machine);
    *num_sections = GUINT16_FROM_LE(*num_sections);
    *size_of_image = GUINT32_FROM_LE(*size_of_image);
    *subsystem = GUINT16_FROM_LE(*subsystem);
    return (size_of_image[0] > 0 && size_of_image[0] <= (uint32_t)MAX_PE_IMAGE_SIZE);
}

static double calc_buffer_entropy(const uint8_t data[], size_t len)
{
    if (len == 0) return 0.0;
    uint64_t hist[256] = { 0 };
    for (size_t i = 0; i < len; i++) {
        hist[data[i]]++;
    }
    double ent = 0.0;
    double inv_total = 1.0 / (double)len;
    for (int i = 0; i < 256; i++) {
        if (hist[i] > 0) {
            double p = (double)hist[i] * inv_total;
            ent -= p * log2(p);
        }
    }
    return ent;
}

static void record_zero_hole(DumpResult *res, size_t hole_off, size_t hole_len)
{
    if (res->holes_count < MAX_RECORDED_HOLES) {
        res->holes[res->holes_count].off = hole_off;
        res->holes[res->holes_count].len = hole_len;
    }
    res->holes_count++;
    res->holes_bytes += hole_len;
}

static void capture_guest_memory(
    uint32_t anchor_id,
    uint64_t va,
    size_t total_len,
    const char *filepath,
    DumpResult *res)
{
    memset(res, 0, sizeof(*res));
    if (!total_len || va > UINT64_MAX - (total_len - 1)) return;
    g_autoptr(GByteArray) buf = g_byte_array_new();
    uint8_t *raw = NULL;
    size_t dumped_len = 0, offset = 0;
    size_t chunk_end = 0, sub_end = 0;
    while (offset < total_len) {
        size_t page_left = PAGE_SIZE_FALLBACK - ((va + offset) & (PAGE_SIZE_FALLBACK - 1));
        size_t request;
        if (offset >= chunk_end) {
            chunk_end = MIN(total_len, offset + CHUNK_SIZE);
            request = chunk_end - offset;
        } else if (offset >= sub_end) {
            sub_end = MIN(chunk_end, offset + SUBCHUNK_SIZE);
            request = sub_end - offset;
        } else {
            request = MIN(sub_end - offset, page_left);
        }
        if (!qemu_plugin_read_memory_vaddr(va + offset, buf, request)) {
            if (request > page_left) {
                if (request <= SUBCHUNK_SIZE) sub_end = offset + request;
                continue;
            }
            if (!dumped_len) break;
            offset += request;
            if (offset - dumped_len >= MAX_ZERO_HOLE_LEN) break;
            continue;
        }
        if (request == total_len) {
            raw = g_byte_array_free(g_steal_pointer(&buf), FALSE);
            dumped_len = total_len;
            break;
        }
        if (!raw) {
            raw = g_try_malloc(total_len);
            if (!raw) return;
        }
        if (offset > dumped_len) {
            memset(raw + dumped_len, 0, offset - dumped_len);
            record_zero_hole(res, dumped_len, offset - dumped_len);
        }
        memcpy(raw + offset, buf->data, request);
        offset += request;
        dumped_len = offset;
    }
    if (!dumped_len) return;
    res->dumped_len = dumped_len;
    res->xxh64 = calc_xxh64(raw, dumped_len, 0);

    if (opt_sha256) {
        res->sha256 = g_compute_checksum_for_data(G_CHECKSUM_SHA256, raw, dumped_len);
    }
    if (opt_entropy) {
        res->entropy = calc_buffer_entropy(raw, dumped_len);
    }

    if (seen_dumps) {
        g_autofree char *key = g_strdup_printf("%u:%zu:%016llx:%s", anchor_id, dumped_len,
                                              (unsigned long long)res->xxh64,
                                              res->sha256 ? res->sha256 : "");
        g_mutex_lock(&dedup_mutex);
        DumpEntry *entry;
        while ((entry = g_hash_table_lookup(seen_dumps, key)) && entry->pending) {
            g_cond_wait(&dedup_done, &dedup_mutex);
        }
        if (entry) {
            res->dedup_of = g_strdup(entry->basename);
            g_mutex_unlock(&dedup_mutex);
            g_free(raw);
            return;
        }
        entry = g_new0(DumpEntry, 1);
        entry->pending = true;
        entry->basename = g_path_get_basename(filepath);
        g_hash_table_insert(seen_dumps, g_strdup(key), entry);
        res->dedup_key = g_steal_pointer(&key);
        g_mutex_unlock(&dedup_mutex);
    }
    res->data = raw;
}

static void on_anchor_exec(unsigned int vcpu_index, void *udata)
{
    CallsiteData *cs = (CallsiteData *)udata;
    if (!cs || cs->anchor_id >= (uint32_t)num_anchors) {
        return;
    }
    AnchorConfig *ac = &anchors[cs->anchor_id];

    uint32_t bit = UINT32_C(1) << cs->anchor_id;
    if (!(__atomic_load_n(&active_anchors, __ATOMIC_RELAXED) & bit)) {
        return;
    }

    const uint64_t rip = cs->insn_vaddr;

    if (ac->after_sec > 0.0 && (double)(g_get_monotonic_time() - start_us) < ac->after_sec * 1e6) {
        return;
    }

    if (ac->user_only && !is_user_mode()) return;
    if (ac->condition) {
        uint64_t cond_matched;
        if (!eval_expr(ac->condition, rip, &cond_matched)) {
            __atomic_add_fetch(&ac->cond_eval_errors, 1, __ATOMIC_RELAXED);
            return;
        }
        if (!cond_matched) {
            return;
        }
    }

    if (ac->every_n > 1) {
        uint64_t attempt;
        if (ac->vcpu_attempt) {
            uint64_t *counter = qemu_plugin_scoreboard_find(ac->vcpu_attempt, vcpu_index);
            attempt = (*counter)++;
        } else {
            attempt = __atomic_fetch_add(&ac->match_attempt, 1, __ATOMIC_RELAXED);
        }
        if (attempt % ac->every_n != 0) return;
    }

    uint64_t hit_no;
    if (ac->max_count) {
        uint64_t previous = __atomic_load_n(&ac->fire_count, __ATOMIC_RELAXED);
        do {
            if (previous >= ac->max_count) return;
            hit_no = previous + 1;
        } while (!__atomic_compare_exchange_n(&ac->fire_count, &previous, hit_no, true,
                                               __ATOMIC_RELAXED, __ATOMIC_RELAXED));
        if (hit_no == ac->max_count) {
            __atomic_fetch_and(&active_anchors, ~bit, __ATOMIC_RELAXED);
        }
    } else {
        hit_no = __atomic_add_fetch(&ac->fire_count, 1, __ATOMIC_RELAXED);
    }

    uint64_t rsp = 0, cr3 = 0;
    if (!read_reg_u64("rsp", &rsp)) read_reg_u64("esp", &rsp);
    read_reg_u64("cr3", &cr3);

    gint64 ts_us = g_get_real_time();
    g_autoptr(GString) json = g_string_sized_new(ac->dump_regs ? 1024 : 384);
    g_string_append_c(json, '{');
    g_string_append_printf(json,
        "\"ts\":%lld,\"event\":\"anchor_hit\",\"anchor\":%u,\"hit\":%llu,\"vcpu\":%u,"
        "\"rip\":\"0x%llx\",\"tb_vaddr\":\"0x%llx\",\"rsp\":\"0x%llx\",\"cr3\":\"0x%llx\"",
        (long long)ts_us, cs->anchor_id, (unsigned long long)hit_no, vcpu_index,
        (unsigned long long)rip, (unsigned long long)cs->tb_vaddr,
        (unsigned long long)rsp, (unsigned long long)cr3);

    if (cs->disas) {
        g_string_append(json, ",\"disas\":\"");
        append_json_escaped(json, cs->disas);
        g_string_append_c(json, '"');
    }
    if (cs->symbol) {
        g_string_append(json, ",\"symbol\":\"");
        append_json_escaped(json, cs->symbol);
        g_string_append_c(json, '"');
    }

    uint64_t mod_base = 0, mod_rva = 0, peb_walks = 0;
    g_autofree char *mod_name = resolve_va_via_peb(rip, cr3, &mod_base, &mod_rva, &peb_walks);
    if (mod_name) {
        g_string_append(json, ",\"module\":\"");
        append_json_escaped(json, mod_name);
        g_string_append_printf(json,
            "\",\"module_base\":\"0x%llx\",\"rva\":\"0x%llx\","
            "\"module_source\":\"peb_walk\",\"peb_walks\":%llu",
            (unsigned long long)mod_base, (unsigned long long)mod_rva,
            (unsigned long long)peb_walks);
    }

    if (ac->pause_on_hit) {
        g_string_append(json, ",\"pause_requested\":true");
    }

    if (ac->dump_regs && g_atomic_int_get(&regs_initialized) && dump_reg_list) {
        g_string_append_printf(json, ",\"regs\":{\"rip\":\"0x%llx\"", (unsigned long long)rip);
        for (guint i = 0; i < dump_reg_list->len; i++) {
            RegEntry *re = g_ptr_array_index(dump_reg_list, i);
            uint64_t val = 0;
            if (read_reg_entry_u64(re, &val)) {
                g_string_append_printf(json, ",\"%s\":\"0x%llx\"",
                    re->name, (unsigned long long)val);
            }
        }
        g_string_append(json, "}");
    }

    WriteJob *job = NULL;
    if (ac->dumpva) {
        uint64_t dump_va = 0;
        if (!eval_expr(ac->dumpva, rip, &dump_va)) {
            g_string_append(json, ",\"dump_error\":\"failed_eval_dumpva\"");
        } else {
            uint64_t dump_len = 0;
            bool pe_ok = true;
            uint16_t magic = 0, machine = 0, sections = 0, subsys = 0;

            if (ac->mode == MODE_PE) {
                uint32_t img_size = 0;
                if (inspect_pe_header(dump_va, &img_size, &magic, &machine, &sections, &subsys)) {
                    dump_len = img_size;
                } else {
                    pe_ok = false;
                    g_string_append(json, ",\"dump_error\":\"invalid_pe_header\"");
                }
            } else if (ac->dumplen) {
                if (!eval_expr(ac->dumplen, rip, &dump_len)) {
                    pe_ok = false;
                    g_string_append(json, ",\"dump_error\":\"failed_eval_dumplen\"");
                } else if (dump_len == 0 || dump_len > (uint64_t)MAX_PE_IMAGE_SIZE) {
                    pe_ok = false;
                    g_string_append(json, ",\"dump_error\":\"invalid_dumplen\"");
                }
            }

            if (pe_ok && dump_len > 0) {
                const char *dir = dump_dir ? dump_dir : ".";
                g_autofree char *fname = g_strdup_printf(
                    "%s/anchor%u-%04llu-vcpu%u-0x%llx-%lld.bin",
                    dir, cs->anchor_id, (unsigned long long)hit_no,
                    vcpu_index, (unsigned long long)dump_va, (long long)ts_us);

                DumpResult dres;
                capture_guest_memory(cs->anchor_id, dump_va, (size_t)dump_len, fname, &dres);

                if (ac->mode == MODE_PE && dres.dumped_len > 0) {
                    g_string_append_printf(json,
                        ",\"pe\":{\"magic\":\"0x%x\",\"machine\":\"0x%x\","
                        "\"sections\":%u,\"subsystem\":%u,\"size_of_image\":%u",
                        magic, machine, sections, subsys, (uint32_t)dump_len);
                }
                if (opt_entropy && dres.dumped_len) {
                    char ent_buf[32];
                    g_ascii_formatd(ent_buf, sizeof(ent_buf), "%.4f", dres.entropy);
                    g_string_append_printf(json, ",\"entropy\":%s", ent_buf);
                }
                if (ac->mode == MODE_PE && dres.dumped_len) {
                    g_string_append_c(json, '}');
                }

                if (dres.holes_count > 0) {
                    g_string_append_printf(json,
                        ",\"zero_holes_count\":%zu,\"zero_holes_bytes\":%zu",
                        dres.holes_count, dres.holes_bytes);
                    if (dres.holes_count > MAX_RECORDED_HOLES) {
                        g_string_append(json, ",\"zero_holes_truncated\":true");
                    }
                    g_string_append(json, ",\"zero_holes\":[");
                    size_t n_rep = dres.holes_count < MAX_RECORDED_HOLES
                                   ? dres.holes_count : MAX_RECORDED_HOLES;
                    for (size_t h = 0; h < n_rep; h++) {
                        g_string_append_printf(json, "%s{\"off\":%zu,\"len\":%zu}",
                            h == 0 ? "" : ",", dres.holes[h].off, dres.holes[h].len);
                    }
                    g_string_append_c(json, ']');
                }

                if (dres.dumped_len == 0) {
                    g_string_append_printf(json,
                        ",\"dump_va\":\"0x%llx\",\"req_len\":%llu,\"dumped_len\":0,"
                        "\"stored\":false,\"dump_error\":\"read_memory_failed\"",
                        (unsigned long long)dump_va, (unsigned long long)dump_len);
                } else {
                    g_string_append_printf(json,
                        ",\"dump_va\":\"0x%llx\",\"req_len\":%llu,\"xxh64\":\"0x%016llx\"",
                        (unsigned long long)dump_va, (unsigned long long)dump_len,
                        (unsigned long long)dres.xxh64);
                    if (dres.sha256) g_string_append_printf(json, ",\"sha256\":\"%s\"", dres.sha256);
                    if (dres.dedup_of) {
                        g_string_append(json, ",\"dumped_len\":0,\"stored\":false,\"dedup_skipped\":true,\"dedup_of\":\"");
                        append_json_escaped(json, dres.dedup_of);
                        g_string_append_c(json, '"');
                    } else {
                        job = g_new0(WriteJob, 1);
                        job->data = dres.data;
                        job->len = dres.dumped_len;
                        job->filepath = g_steal_pointer(&fname);
                        job->dedup_key = dres.dedup_key;
                        job->notify = ac->pause_on_hit;
                    }
                }

                g_free(dres.sha256);
                g_free(dres.dedup_of);
            }
        }
    }

    if (ac->pause_on_hit || ac->exit_on_hit) {
        flush_writer_queue();
    }

    if (job) {
        job->json = g_steal_pointer(&json);
        submit_dump_write(job, ac->pause_on_hit || ac->exit_on_hit || opt_fsync_every);
    } else {
        g_string_append_c(json, '}');
        log_json_line(json->str);
        if (ac->pause_on_hit) notify_external_orchestrator(json->str);
    }

    if (ac->exit_on_hit) {
        g_mutex_lock(&log_mutex);
        if (log_fp) {
            fflush(log_fp);
            fsync(fileno(log_fp));
        }
        g_mutex_unlock(&log_mutex);
        _exit(0);
    }
}

static void free_callsite_data(gpointer data)
{
    CallsiteData *cs = (CallsiteData *)data;
    if (!cs) return;
    g_free(cs->disas);
    g_free(cs->symbol);
    g_free(cs);
}

static bool match_masked(
    const uint8_t buf[],
    const uint8_t sig[],
    const uint8_t mask[],
    size_t len)
{
    for (size_t i = 1; i < len; i++) {
        if ((buf[i] & mask[i]) != sig[i]) {
            return false;
        }
    }
    return true;
}

static guint callsite_hash(gconstpointer key)
{
    const CallsiteData *site = key;
    return (guint)(site->insn_vaddr * 31 + site->tb_vaddr) ^ site->anchor_id;
}

static gboolean same_callsite(gconstpointer first, gconstpointer second)
{
    const CallsiteData *left = first, *right = second;
    return left->anchor_id == right->anchor_id && left->insn_vaddr == right->insn_vaddr &&
           left->tb_vaddr == right->tb_vaddr && left->size == right->size &&
           memcmp(left->bytes, right->bytes, left->size) == 0;
}

static void flush_callsites(void *userdata)
{
    (void)userdata;
    g_hash_table_remove_all(callsite_pool);
}

static void register_candidates(struct qemu_plugin_insn *insn, uint64_t addr, uint64_t tb_addr,
                                uint32_t active, const uint8_t *bytes, size_t available)
{
    uint32_t candidates = by_address[addr & 255];
    if (available) candidates |= by_first_byte[bytes[0]];
    candidates &= active;
    while (candidates) {
        unsigned index = (unsigned)__builtin_ctz(candidates);
        candidates &= candidates - 1;
        const AnchorConfig *anchor = &anchors[index];
        if (anchor->use_va) {
            if (anchor->target_va != addr) continue;
        } else if (available < anchor->sig_len ||
                   !match_masked(bytes, anchor->sig, anchor->mask, anchor->sig_len)) {
            continue;
        }

        CallsiteData key = { .anchor_id = index, .insn_vaddr = addr, .tb_vaddr = tb_addr };
        key.size = qemu_plugin_insn_data(insn, key.bytes, sizeof(key.bytes));
        g_mutex_lock(&callsite_mutex);
        CallsiteData *site = g_hash_table_lookup(callsite_pool, &key);
        if (!site) {
            site = g_new(CallsiteData, 1);
            *site = key;
            site->disas = qemu_plugin_insn_disas(insn);
            site->symbol = g_strdup(qemu_plugin_insn_symbol(insn));
            g_hash_table_insert(callsite_pool, site, site);
        }
        g_mutex_unlock(&callsite_mutex);
        qemu_plugin_register_vcpu_insn_exec_cb(insn, on_anchor_exec, QEMU_PLUGIN_CB_R_REGS, site);
    }
}

typedef struct {
    struct qemu_plugin_insn *insn;
    uint64_t addr;
    size_t offset;
} InsnInfo;

static void scan_signatures(struct qemu_plugin_tb *tb, size_t count, uint64_t tb_addr, uint32_t active)
{
    InsnInfo stack_info[STACK_TB_INSNS];
    uint8_t stack_bytes[STACK_TB_INSNS * 16];
    g_autofree InsnInfo *heap_info = count > STACK_TB_INSNS ? g_new(InsnInfo, count) : NULL;
    g_autofree uint8_t *heap_bytes = count > STACK_TB_INSNS ? g_malloc_n(count, 16) : NULL;
    InsnInfo *info = heap_info ? heap_info : stack_info;
    uint8_t *bytes = heap_bytes ? heap_bytes : stack_bytes;
    size_t first = 0, used = 0;
    for (size_t index = 0; index < count; index++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, index);
        uint64_t addr = qemu_plugin_insn_vaddr(insn);
        if (index > first && addr != info[first].addr + used) {
            for (size_t pos = first; pos < index; pos++) {
                register_candidates(info[pos].insn, info[pos].addr, tb_addr, active,
                                    bytes + info[pos].offset, used - info[pos].offset);
            }
            first = index;
            used = 0;
        }
        info[index] = (InsnInfo){ insn, addr, used };
        used += qemu_plugin_insn_data(insn, bytes + used, 16);
    }
    for (size_t pos = first; pos < count; pos++) {
        register_candidates(info[pos].insn, info[pos].addr, tb_addr, active,
                            bytes + info[pos].offset, used - info[pos].offset);
    }
}

static void vcpu_tb_trans_cb(struct qemu_plugin_tb *tb, void *userdata)
{
    (void)userdata;
    uint32_t active = __atomic_load_n(&active_anchors, __ATOMIC_RELAXED);
    if (!active) return;
    size_t count = qemu_plugin_tb_n_insns(tb);
    uint64_t tb_addr = qemu_plugin_tb_vaddr(tb);
    if (active & signature_anchors) {
        scan_signatures(tb, count, tb_addr, active);
        return;
    }
    for (size_t index = 0; index < count; index++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, index);
        uint64_t addr = qemu_plugin_insn_vaddr(insn);
        if (by_address[addr & 255] & active) {
            register_candidates(insn, addr, tb_addr, active, NULL, 0);
        }
    }
}

static void index_anchor(AnchorConfig *anchor)
{
    uint32_t bit = UINT32_C(1) << anchor->id;
    active_anchors |= bit;
    if (anchor->use_va) {
        by_address[anchor->target_va & 255] |= bit;
    } else {
        signature_anchors |= bit;
        if (anchor->mask[0]) {
            by_first_byte[anchor->sig[0]] |= bit;
        } else {
            for (size_t byte = 0; byte < G_N_ELEMENTS(by_first_byte); byte++) {
                by_first_byte[byte] |= bit;
            }
        }
    }
    if (anchor->every_per_vcpu && anchor->every_n > 1) {
        anchor->vcpu_attempt = qemu_plugin_scoreboard_new(sizeof(uint64_t));
    }
}

static void free_config(void)
{
    for (int index = 0; index < num_anchors; index++) {
        AnchorConfig *anchor = &anchors[index];
        g_free(anchor->dumpva_expr);
        g_free(anchor->dumplen_expr);
        g_free(anchor->cond_expr);
        free_expr(anchor->dumpva);
        free_expr(anchor->dumplen);
        free_expr(anchor->condition);
    }
    num_anchors = 0;
    g_clear_pointer(&dump_dir, g_free);
    g_clear_pointer(&log_path, g_free);
    g_clear_pointer(&notify_sock_path, g_free);
}

static void plugin_atexit_cb(void *userdata)
{
    (void)userdata;

    __atomic_store_n(&active_anchors, 0, __ATOMIC_RELAXED);

    if (g_atomic_int_get(&writer_running)) {
        flush_writer_queue();
        g_mutex_lock(&writer_mutex);
        g_queue_push_tail(&writer_queue, NULL);
        g_cond_signal(&writer_cond);
        g_mutex_unlock(&writer_mutex);
        g_thread_join(writer_thread);
        writer_thread = NULL;
        g_atomic_int_set(&writer_running, 0);
    }

    g_autoptr(GString) exit_json = g_string_new("{\"event\":\"plugin_exit\",\"status\":\"graceful\"");
    g_string_append_printf(exit_json, ",\"peb_walks\":%llu,\"anchors\":[",
                           (unsigned long long)peb_walk_total);
    for (int a = 0; a < num_anchors; a++) {
        AnchorConfig *ac = &anchors[a];
        uint64_t fires = __atomic_load_n(&ac->fire_count, __ATOMIC_RELAXED);
        uint64_t cerrs = __atomic_load_n(&ac->cond_eval_errors, __ATOMIC_RELAXED);
        g_string_append_printf(exit_json, "%s{\"id\":%d,\"hits\":%llu,\"cond_eval_errors\":%llu}",
                               a == 0 ? "" : ",", a,
                               (unsigned long long)fires, (unsigned long long)cerrs);
        if (ac->vcpu_attempt) qemu_plugin_scoreboard_free(ac->vcpu_attempt);
    }
    g_string_append(exit_json, "]}");
    log_json_line(exit_json->str);

    g_mutex_lock(&log_mutex);
    if (log_fp) {
        fflush(log_fp);
        fsync(fileno(log_fp));
        fclose(log_fp);
        log_fp = NULL;
    }
    g_mutex_unlock(&log_mutex);

    if (callsite_pool) {
        g_hash_table_destroy(callsite_pool);
        callsite_pool = NULL;
    }
    if (seen_dumps) {
        g_hash_table_destroy(seen_dumps);
        seen_dumps = NULL;
    }
    g_mutex_lock(&peb_cache_mutex);
    if (peb_cached_modules) {
        g_ptr_array_free(peb_cached_modules, TRUE);
        peb_cached_modules = NULL;
    }
    g_mutex_unlock(&peb_cache_mutex);

    g_mutex_lock(&reg_init_mutex);
    g_atomic_int_set(&regs_initialized, 0);
    if (reg_by_name) {
        g_hash_table_destroy(reg_by_name);
        reg_by_name = NULL;
    }
    if (dump_reg_list) {
        g_ptr_array_free(dump_reg_list, TRUE);
        dump_reg_list = NULL;
    }
    g_mutex_unlock(&reg_init_mutex);

    free_config();
}

static bool parse_bool_opt(const char *val, bool out[1])
{
    if (!val) return false;
    if (g_strcmp0(val, "1") == 0 || g_ascii_strcasecmp(val, "on") == 0 ||
        g_ascii_strcasecmp(val, "true") == 0 || g_ascii_strcasecmp(val, "yes") == 0) {
        out[0] = true;
        return true;
    }
    if (g_strcmp0(val, "0") == 0 || g_ascii_strcasecmp(val, "off") == 0 ||
        g_ascii_strcasecmp(val, "false") == 0 || g_ascii_strcasecmp(val, "no") == 0) {
        out[0] = false;
        return true;
    }
    return false;
}

static bool parse_u64_opt(const char *val, uint64_t out[1])
{
    if (!val || !g_ascii_isdigit(val[0])) return false;
    char *endptr = NULL;
    errno = 0;
    uint64_t v = g_ascii_strtoull(val, &endptr, 0);
    if (errno != 0 || !endptr || endptr[0] != '\0') {
        return false;
    }
    out[0] = v;
    return true;
}

static bool parse_double_opt(const char *val, double out[1])
{
    if (!val || val[0] == '\0') return false;
    char *endptr = NULL;
    errno = 0;
    double v = g_ascii_strtod(val, &endptr);
    if (errno != 0 || !endptr || endptr == val || !isfinite(v) || v < 0.0) {
        return false;
    }
    if (endptr[0] == '\0' || g_ascii_strcasecmp(endptr, "s") == 0 ||
        g_ascii_strcasecmp(endptr, "sec") == 0) {
        out[0] = v;
        return true;
    }
    if (g_ascii_strcasecmp(endptr, "ms") == 0) {
        out[0] = v / 1000.0;
        return true;
    }
    if (g_ascii_strcasecmp(endptr, "m") == 0 || g_ascii_strcasecmp(endptr, "min") == 0) {
        out[0] = v * 60.0;
        return isfinite(out[0]);
    }
    if (g_ascii_strcasecmp(endptr, "h") == 0) {
        out[0] = v * 3600.0;
        return isfinite(out[0]);
    }
    return false;
}

static AnchorConfig *alloc_new_anchor(void)
{
    if (num_anchors >= MAX_ANCHORS) {
        return NULL;
    }
    AnchorConfig *ac = &anchors[num_anchors];
    memset(ac, 0, sizeof(*ac));
    ac->id        = num_anchors++;
    ac->dump_regs = true;
    ac->max_count = 1;
    ac->every_n   = 1;
    return ac;
}

static AnchorConfig *current_or_new_anchor(bool is_trigger_key)
{
    if (num_anchors == 0) {
        return alloc_new_anchor();
    }
    AnchorConfig *cur = &anchors[num_anchors - 1];
    if (is_trigger_key && (cur->use_sig || cur->use_va)) {
        return alloc_new_anchor();
    }
    return cur;
}

static void apply_guest_bits_preset(int bits)
{
    if (bits == 32) {
        peb_cfg.guest_bits   = 32;
        peb_cfg.teb_peb_off  = 0x30;
        peb_cfg.peb_ldr_off  = 0x0c;
        peb_cfg.ldr_list_off = 0x0c;
        peb_cfg.ldr_base_off = 0x18;
        peb_cfg.ldr_size_off = 0x20;
        peb_cfg.ldr_name_off = 0x2c;
    } else {
        peb_cfg.guest_bits   = 64;
        peb_cfg.teb_peb_off  = 0x60;
        peb_cfg.peb_ldr_off  = 0x18;
        peb_cfg.ldr_list_off = 0x10;
        peb_cfg.ldr_base_off = 0x30;
        peb_cfg.ldr_size_off = 0x40;
        peb_cfg.ldr_name_off = 0x58;
    }
}

static int parse_options(int argc, char **argv)
{
    for (int index = 0; index < argc; index++) {
        if (!g_str_has_prefix(argv[index], "guest_bits=")) continue;
        uint64_t bits;
        const char *value = argv[index] + strlen("guest_bits=");
        if (!parse_u64_opt(value, &bits) || (bits != 32 && bits != 64)) {
            fprintf(stderr, "[anchor] guest_bits must be 32 or 64, got %s\n", value);
            return -1;
        }
        apply_guest_bits_preset((int)bits);
    }
    for (int i = 0; i < argc; i++) {
        char *opt = argv[i];
        char *eq = strchr(opt, '=');
        if (!eq) {
            fprintf(stderr, "[anchor] Invalid option without '=': %s\n", opt);
            return -1;
        }

        g_autofree char *key = g_strndup(opt, (size_t)(eq - opt));
        const char *val = eq + 1;

        if (g_strcmp0(key, "dumpdir") == 0) {
            g_free(dump_dir);
            dump_dir = g_strdup(val);
        } else if (g_strcmp0(key, "out") == 0) {
            g_free(log_path);
            log_path = g_strdup(val);
        } else if (g_strcmp0(key, "sock") == 0) {
            struct sockaddr_un tmp_un;
            if (strlen(val) >= sizeof(tmp_un.sun_path)) {
                fprintf(stderr, "[anchor] sock path too long (max %zu bytes): %s\n",
                        sizeof(tmp_un.sun_path) - 1, val);
                return -1;
            }
            g_free(notify_sock_path);
            notify_sock_path = g_strdup(val);
        } else if (g_strcmp0(key, "dedup") == 0) {
            if (!parse_bool_opt(val, &dedup_enabled)) {
                fprintf(stderr, "[anchor] Invalid boolean for dedup=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "entropy") == 0) {
            if (!parse_bool_opt(val, &opt_entropy)) {
                fprintf(stderr, "[anchor] Invalid boolean for entropy=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "sha256") == 0) {
            if (!parse_bool_opt(val, &opt_sha256)) {
                fprintf(stderr, "[anchor] Invalid boolean for sha256=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "fsync_every") == 0) {
            if (!parse_bool_opt(val, &opt_fsync_every)) {
                fprintf(stderr, "[anchor] Invalid boolean for fsync_every=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "async_write") == 0) {
            if (!parse_bool_opt(val, &opt_async_write)) {
                fprintf(stderr, "[anchor] Invalid boolean for async_write=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "peb_walk") == 0) {
            if (!parse_bool_opt(val, &peb_cfg.enabled)) {
                fprintf(stderr, "[anchor] Invalid boolean for peb_walk=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "peb_ttl") == 0) {
            double ttl_s = 0.0;
            if (!parse_double_opt(val, &ttl_s) || ttl_s * 1e6 >= 0x1p63) {
                fprintf(stderr,
                        "[anchor] Invalid peb_ttl=%s (allowed suffixes: ms, s, sec, m, min, h)\n",
                        val);
                return -1;
            }
            peb_cfg.ttl_us = (gint64)(ttl_s * 1000000.0);
        } else if (g_strcmp0(key, "guest_bits") == 0) {
            continue;
        } else if (g_strcmp0(key, "teb_peb_off") == 0) {
            if (!parse_u64_opt(val, &peb_cfg.teb_peb_off)) return -1;
        } else if (g_strcmp0(key, "peb_ldr_off") == 0) {
            if (!parse_u64_opt(val, &peb_cfg.peb_ldr_off)) return -1;
        } else if (g_strcmp0(key, "ldr_list_off") == 0) {
            if (!parse_u64_opt(val, &peb_cfg.ldr_list_off)) return -1;
        } else if (g_strcmp0(key, "ldr_base_off") == 0) {
            if (!parse_u64_opt(val, &peb_cfg.ldr_base_off)) return -1;
        } else if (g_strcmp0(key, "ldr_size_off") == 0) {
            if (!parse_u64_opt(val, &peb_cfg.ldr_size_off)) return -1;
        } else if (g_strcmp0(key, "ldr_name_off") == 0) {
            if (!parse_u64_opt(val, &peb_cfg.ldr_name_off)) return -1;
        } else if (g_strcmp0(key, "anchor") == 0) {
            if (g_strcmp0(val, "new") != 0) {
                fprintf(stderr, "[anchor] Expected anchor=new, got anchor=%s\n", val);
                return -1;
            }
            if (num_anchors == 1 && !anchors[0].use_sig && !anchors[0].use_va &&
                !anchors[0].dumpva_expr && !anchors[0].cond_expr) {
                continue;
            }
            if (!alloc_new_anchor()) {
                fprintf(stderr, "[anchor] Exceeded MAX_ANCHORS (%d)\n", MAX_ANCHORS);
                return -1;
            }
        } else if (g_strcmp0(key, "sig") == 0) {
            AnchorConfig *ac = current_or_new_anchor(true);
            if (!ac || !parse_sig_hex(val, ac->sig, ac->mask, &ac->sig_len)) {
                fprintf(stderr, "[anchor] Invalid sig=%s\n", val);
                return -1;
            }
            ac->use_sig = true;
            if (ac->sig_len > 15) {
                fprintf(stderr,
                        "[anchor] warn: anchor #%d sig is %zuB (>15B), matches only inside one TB\n",
                        ac->id, ac->sig_len);
            }
        } else if (g_strcmp0(key, "va") == 0) {
            AnchorConfig *ac = current_or_new_anchor(true);
            if (!ac || !parse_u64_opt(val, &ac->target_va)) {
                fprintf(stderr, "[anchor] Invalid va=%s\n", val);
                return -1;
            }
            ac->use_va = true;
        } else if (g_strcmp0(key, "user_only") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_bool_opt(val, &ac->user_only)) {
                fprintf(stderr, "[anchor] Invalid boolean for user_only=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "mode") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (g_strcmp0(val, "pe") == 0) ac->mode = MODE_PE;
            else if (g_strcmp0(val, "raw") == 0) ac->mode = MODE_RAW;
            else {
                fprintf(stderr, "[anchor] Unknown mode=%s (expected raw or pe)\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "dumpva") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            g_free(ac->dumpva_expr);
            ac->dumpva_expr = g_strdup(val);
        } else if (g_strcmp0(key, "dumplen") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            g_free(ac->dumplen_expr);
            ac->dumplen_expr = g_strdup(val);
        } else if (g_strcmp0(key, "cond") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            g_free(ac->cond_expr);
            ac->cond_expr = g_strdup(val);
        } else if (g_strcmp0(key, "regs") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_bool_opt(val, &ac->dump_regs)) {
                fprintf(stderr, "[anchor] Invalid boolean for regs=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "once") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            bool once_flag = false;
            if (!parse_bool_opt(val, &once_flag)) {
                fprintf(stderr, "[anchor] Invalid boolean for once=%s\n", val);
                return -1;
            }
            ac->max_count = once_flag ? 1 : 0;
        } else if (g_strcmp0(key, "count") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_u64_opt(val, &ac->max_count)) {
                fprintf(stderr, "[anchor] Invalid count=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "every") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_u64_opt(val, &ac->every_n) || !ac->every_n) {
                fprintf(stderr, "[anchor] Invalid every=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "every_per_vcpu") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_bool_opt(val, &ac->every_per_vcpu)) {
                fprintf(stderr, "[anchor] Invalid boolean for every_per_vcpu=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "after") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_double_opt(val, &ac->after_sec)) {
                fprintf(stderr,
                        "[anchor] Invalid after=%s (allowed suffixes: ms, s, sec, m, min, h)\n",
                        val);
                return -1;
            }
        } else if (g_strcmp0(key, "pause") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_bool_opt(val, &ac->pause_on_hit)) {
                fprintf(stderr, "[anchor] Invalid boolean for pause=%s\n", val);
                return -1;
            }
        } else if (g_strcmp0(key, "exit") == 0) {
            AnchorConfig *ac = current_or_new_anchor(false);
            if (!parse_bool_opt(val, &ac->exit_on_hit)) {
                fprintf(stderr, "[anchor] Invalid boolean for exit=%s\n", val);
                return -1;
            }
            if (ac->exit_on_hit) {
                fprintf(stderr,
                        "[anchor] warn: exit=1 cuts drcov/cflow/uftrace output, try pause=1\n");
            }
        } else {
            fprintf(stderr, "[anchor] Unknown parameter: %s\n", opt);
            return -1;
        }
    }

    if (num_anchors == 0) {
        fprintf(stderr, "[anchor] No anchors configured (specify sig= or va=)\n");
        return -1;
    }

    for (int a = 0; a < num_anchors; a++) {
        AnchorConfig *ac = &anchors[a];
        if (!ac->use_sig && !ac->use_va) {
            fprintf(stderr, "[anchor] Anchor #%d has no trigger (sig= or va= required)\n", a);
            return -1;
        }
        if (ac->dumpva_expr && !ac->dumplen_expr && ac->mode != MODE_PE) {
            fprintf(stderr, "[anchor] Anchor #%d has dumpva=%s but neither dumplen= nor mode=pe is set\n",
                    a, ac->dumpva_expr);
            return -1;
        }
        if ((ac->dumplen_expr || ac->mode == MODE_PE) && !ac->dumpva_expr) {
            fprintf(stderr, "[anchor] Anchor #%d specifies dump mode/length without dumpva=\n", a);
            return -1;
        }
        if (!compile_expr(a, "dumpva", ac->dumpva_expr, &ac->dumpva) ||
            !compile_expr(a, "dumplen", ac->dumplen_expr, &ac->dumplen) ||
            !compile_expr(a, "cond", ac->cond_expr, &ac->condition)) return -1;
    }

    if (dump_dir && (!*dump_dir || g_mkdir_with_parents(dump_dir, 0700) != 0)) {
        fprintf(stderr, "[anchor] Cannot create dump directory '%s': %s\n", dump_dir,
                *dump_dir ? strerror(errno) : "empty path");
        return -1;
    }
    if (log_path) {
        g_autofree char *parent = g_path_get_dirname(log_path);
        if (g_mkdir_with_parents(parent, 0700) != 0) {
            fprintf(stderr, "[anchor] Cannot create log directory %s: %s\n", parent, strerror(errno));
            return -1;
        }
        log_fp = fopen(log_path, "w");
        if (!log_fp) {
            fprintf(stderr, "[anchor] Cannot open log file %s: %s\n", log_path, strerror(errno));
            return -1;
        }
    }

    return 0;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(
    qemu_plugin_id_t id,
    const qemu_info_t *info,
    int argc,
    char **argv)
{
    system_emulation = info->system_emulation;
    if (!strcmp(info->target_name, "i386")) {
        apply_guest_bits_preset(32);
    } else if (strcmp(info->target_name, "x86_64")) {
        fprintf(stderr, "[anchor] Unsupported target: %s\n", info->target_name);
        return -1;
    }
    if (parse_options(argc, argv) != 0) {
        free_config();
        return -1;
    }
    start_us = g_get_monotonic_time();
    callsite_pool = g_hash_table_new_full(callsite_hash, same_callsite, NULL, free_callsite_data);
    bool needs_writer = false;
    for (int index = 0; index < num_anchors; index++) {
        AnchorConfig *anchor = &anchors[index];
        index_anchor(anchor);
        if (anchor->dumpva && !anchor->pause_on_hit && !anchor->exit_on_hit) needs_writer = true;
    }
    if (dedup_enabled) seen_dumps = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, free_dump_entry);
    if (opt_async_write && needs_writer && !opt_fsync_every) {
        g_atomic_int_set(&writer_running, 1);
        writer_thread = g_thread_new("anchor-writer", writer_thread_func, NULL);
    }

    g_autofree char *start_msg = g_strdup_printf(
        "{\"ts\":%lld,\"pid\":%d,\"event\":\"plugin_start\",\"status\":\"running\","
        "\"async_write\":%s,\"entropy\":%s,\"sha256\":%s}",
        (long long)g_get_real_time(), (int)getpid(),
        opt_async_write ? "true" : "false",
        opt_entropy ? "true" : "false",
        opt_sha256 ? "true" : "false");
    log_json_line(start_msg);

    qemu_plugin_register_vcpu_init_cb(id, vcpu_init_cb, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans_cb, NULL);
    qemu_plugin_register_flush_cb(id, flush_callsites, NULL);
    qemu_plugin_register_atexit_cb(id, plugin_atexit_cb, NULL);

    return 0;
}
