#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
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
#include <sys/mman.h>
#include <sys/uio.h>
#include <pthread.h>
#ifdef __SSE2__
#include <emmintrin.h>
#endif
#if defined(ANCHOR_WITH_OPENSSL) || defined(ANCHOR_WITH_CAPSTONE)
#include <dlfcn.h>
#endif
#ifdef ANCHOR_WITH_CAPSTONE
#include <capstone.h>
#endif
#ifdef ANCHOR_WITH_OPENSSL
#include <openssl/evp.h>
#endif
#ifdef ANCHOR_WITH_ZSTD
#include <zstd.h>
#endif
#include <sys/socket.h>
#include <sys/un.h>
#include <glib.h>
#include <qemu-plugin.h>

#include "crypto_match.h"

enum {
    MAX_ANCHORS         = 32,
    MAX_SIG_LEN         = 128,
    MAX_EXPR_DEPTH      = 64,
    MAX_PEB_MODULES     = 1024,
    STACK_TB_INSNS      = 256,
    SOCK_TIMEOUT_MS     = 50,
    CHUNK_SIZE          = (1 << 20),
    DIRECT_READ_LIMIT   = (64 << 20),
    SUBCHUNK_SIZE       = (1 << 16),
    PAGE_SIZE_FALLBACK  = 4096,
    MAX_STACK_BYTES     = 4096,
    MAX_VALUES          = 64,
    MAX_NAMED_DUMPS     = 16,
    MAX_FLOW_KEYS       = 4096,
    MAX_TB_HISTORY      = 4096,
    MAX_FRAMES          = 256,
    MAX_WATCH_RANGES    = 64,
    DEFAULT_WATCH_SHADOW = 65536,
    MAX_PENDING_FRAMES  = 16384,
    PEB_CACHE_SLOTS     = 8,
    MAX_WRITE_RETRIES   = 10,
    MAX_PE_IMAGE_SIZE   = (512 << 20),
    MAX_RECORDED_HOLES  = 16,
    MAX_MODIFIED_RANGES = 64,
    MAX_WRITER_QUEUE    = 8,
    DEFAULT_QUEUE_BYTES = (128 << 20),
    DEFAULT_PEB_TTL_US  = 1000000
};

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

typedef enum {
    MODE_RAW = 0,
    MODE_PE  = 1
} DumpMode;

typedef struct {
    struct qemu_plugin_register *handle;
    char *name, *json_field;
    uint64_t mask;
    int shift;
    unsigned slot;
} RegEntry;

/* Raw values live for one execution callback only. Aliases share a slot,
 * so e.g. EAX, AH and AL are all derived from a single register read. */
typedef struct {
    uint64_t valid;
    uint64_t raw[64];
} RegisterCache;

typedef struct Expr Expr;

typedef struct {
    size_t off;
    size_t len;
} ByteRange;

typedef struct SharedCapture SharedCapture;
#ifdef ANCHOR_WITH_OPENSSL
typedef EVP_MD_CTX DigestState;
#else
typedef GChecksum DigestState;
#endif

typedef struct {
    size_t len, read_len;
    SharedCapture *shared;
    size_t holes_count, holes_bytes;
    ByteRange holes[MAX_RECORDED_HOLES];
    uint8_t *data, *unreadable;
    size_t page_count, first_offset;
    /* While queued, a single changed chunk may overlay a shared buffer. */
    GByteArray *patch;
    size_t patch_offset, verified_prefix;
    uint64_t compared_to;
} Capture;

typedef enum { DIFF_OFF, DIFF_RANGES, DIFF_PAGES } DiffMode;
typedef enum { HOLES_ZERO, HOLES_TRIM, HOLES_LEGACY } HolePolicy;

typedef struct {
    char *name;
    Expr *expr;
} NamedValue;

typedef struct {
    uint64_t generation;
    uint64_t count;
    uint64_t visits;
} VcpuAttempts;

typedef struct {
    uint64_t candidates, filtered, cond_rejected, cond_eval_errors;
    uint64_t eligible, sampled_out, hits;
    uint64_t read_errors, write_errors, write_retries, partial_reads;
    uint64_t stored, duplicates, bytes_read, bytes_stored, bytes_reused;
    uint64_t exec_us, processing_us, compact_captures;
    uint64_t boundary_checks, boundary_mismatch, boundary_unreadable;
    uint64_t expect_checks, expect_mismatch, expect_unreadable;
    uint64_t time_filtered, privilege_filtered, module_filtered, process_filtered;
    uint64_t rva_filtered, pid_filtered, tid_filtered;
    uint64_t unchanged, change_errors, no_frame, save_errors, link_overflow;
    uint64_t watch_events, watch_errors;
} AnchorStats;

typedef struct {
    uint64_t va, cr3, hit, sample_hit, xxh64;
    size_t len;
    uint8_t *data;
    SharedCapture *shared;
    char *path, *sha256;
    double entropy;
    uint8_t *unreadable;
    size_t page_count;
    GList lru;
} Snapshot;

/* Deduplication, checkpoints and deltas belong to one named stream. */
typedef struct {
    char *name;
    Expr *address, *length;
    bool pe;
    GHashTable *seen;
    Snapshot prev;
    uint64_t since_full;
    SharedCapture *latest; /* weak, protected by capture_mutex */
} DumpStream;

/* A writer job or a history slot owns each reference. The stream never
 * keeps a buffer alive by itself. Only the serialized writer touches hash. */
struct SharedCapture {
    DumpStream *stream;
    unsigned refs;
    uint64_t serial;
    size_t len;
    uint8_t *data;
    bool analyzed;
    uint64_t hash;
    double entropy;
    char sha256[65];
    uint32_t *histogram;
    DigestState *sha_prefix;
};

typedef struct {
    uint64_t hash;
    size_t len;
    const char *sha256;
} DumpKey;

typedef struct {
    DumpKey key;
    uint64_t hit;
    GHashTable *table;
    GList lru;
    char basename[];
} StoredDump;

typedef struct {
    uint64_t cr3, pid, thread;
} FlowKey;

typedef struct {
    uint64_t hit, generation, valid;
    uint64_t values[];
} SavedFrame;

typedef struct {
    FlowKey key;
    uint64_t value;
    GList link;
} ChangeSample;

typedef struct {
    FlowKey key;
    uint64_t first, last, hit, events;
    uint8_t *shadow, *unknown;
} WatchRange;

typedef struct AnchorConfig {
    int id;
    char *name;
    bool enabled;
    char *enable_name;
    struct AnchorConfig *source, *target;
    GPtrArray *saves;
    GHashTable *frames, *last_values;
    GQueue change_lru;
    uint64_t pending;
    bool blocked;
    Expr *onchange;
    Expr *watch, *watchlen;
    unsigned watchmode;
    bool watch_thread, watch_options;
    uint64_t watch_count, watch_min, watch_max, watching, watch_shadow, watch_pages;
    GPtrArray *ranges;
    GMutex watch_mutex;

    bool use_sig, cross_tb, expect;
    uint8_t sig[MAX_SIG_LEN];
    uint8_t mask[MAX_SIG_LEN];
    size_t sig_len;

    bool use_va, use_rva;
    uint64_t target_va, target_rva;
    char *module, *process;
    uint64_t pid, tid;
    bool user_only;

    DumpMode mode;
    DiffMode diff;
    HolePolicy holes;
    bool compress;
    char *dumpva_expr, *dumplen_expr, *cond_expr;
    Expr *dumpva, *dumplen, *condition;
    bool dump_regs;
    char **selected_regs;
    const RegEntry **selected_entries;
    GPtrArray *values;
    size_t stack_bytes;
    unsigned history, history_after, callstack;
    bool pause_on_hit, exit_on_hit;
    bool needs_context, checks_modules;

    uint64_t max_count, every_n;
    bool every_per_vcpu;
    double after_sec;

    uint64_t generation;
    bool simple_stride;
    uint64_t stride_selected;
    struct qemu_plugin_scoreboard *vcpu_attempt, *exhausted;
    AnchorStats stats;
    DumpStream primary;
    GPtrArray *dumps;
    uint64_t full_every;
    bool page_map;
    GMutex diff_mutex;
} AnchorConfig;

/* Only the execution callback reads QEMU state. Jobs own all buffers and
 * the unfinished JSON object until processing and (if needed) storage finish. */
typedef struct WriteJob {
    AnchorConfig *ac;
    DumpStream *stream;
    struct WriteJob *next;
    uint64_t total_bytes;
    char *filepath;
    Capture capture;
    size_t req_len;
    uint64_t va, cr3, hit;
    GString *json;
    bool notify;
    bool pe;
    uint16_t magic, machine, sections, subsystem;
} WriteJob;

typedef struct {
    int bits;
    uint64_t peb, head, first, last, image_base;
} PebRoot;

typedef struct {
    uint64_t cr3;
    PebRoot roots[2];
    unsigned count;
} PebKey;

typedef struct {
    RegisterCache *regs;
    bool identified, resolved;
    PebKey peb;
    uint64_t rip, cr3, base, rva, image_base, pid, tid, walks;
    uint32_t module_size;
    const char *module, *process, *module_folded, *process_folded;
    FlowKey key;
    SavedFrame *input;
    bool had_sample;
    uint64_t before, current;
    GString *link_json;
    GPtrArray *modules;
} GuestContext;

typedef struct {
    uint32_t matches, verify;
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
    uint64_t teb_peb_off, teb_client_id_off, peb_image_off;
    uint64_t peb_ldr_off;
    uint64_t ldr_list_off;
    uint64_t ldr_base_off;
    uint64_t ldr_size_off;
    uint64_t ldr_name_off;
} PebWalkConfig;

typedef struct {
    uint64_t next, base, name_addr;
    uint32_t size, lengths;
} LoaderNode;

typedef struct {
    uint64_t base, entry, predecessor, successor;
    uint32_t size;
    int bits;
    char *name, *folded;
    uint16_t name_len;
    uint8_t raw_name[];
} PebModuleEntry;

static AnchorConfig anchors[MAX_ANCHORS];
static int num_anchors = 0;
static uint32_t active_anchors;
static uint32_t signature_anchors, configured_anchors;
static uint32_t linked_targets;
static uint32_t armed_watches;
static uint32_t watch_by_page[64];
static uint64_t watched_min, watched_max;
static GMutex watch_index_mutex;
static unsigned watch_types;
static GMutex flow_mutex;
static uint32_t by_first_byte[256], by_second_byte[256];
static uint32_t by_address[256];
static bool system_emulation;
static bool crypto_enabled, crypto_compact;
static CryptoLevel crypto_minimum = CRYPTO_PARTIAL;
static char *crypto_module, *crypto_process;
static uint64_t crypto_limit = 4096, crypto_matches, crypto_site_overflow;
static GHashTable *crypto_sites, *crypto_seen;
static GMutex crypto_mutex;
/* A direct-mapped cache of already reported linux-user sites. A collision
 * only causes another exact lookup. No plugin callback on a hot cache hit. */
enum { CRYPTO_SLOTS = 1024, CRYPTO_RECEIPTS = 4096 };
static struct qemu_plugin_scoreboard *crypto_slots, *crypto_gate;
static uint64_t crypto_serial;
typedef struct {
    uint64_t serial;
    struct CryptoSite *site;
    unsigned index;
} CryptoReceipt;

/* A vCPU stores a one-based index in the last scoreboard word. Never
 * expose host pointers to generated code. Entries stay put until a flush. */
static CryptoReceipt *crypto_batches;
static unsigned crypto_refs;
static void crypto_drain(unsigned vcpu, void *unused);
static void crypto_drain_all(void);
static uint64_t guest_max_addr = UINT64_MAX;

_Static_assert(MAX_ANCHORS <= 32, "anchor masks require at most 32 entries");

static PebWalkConfig peb_cfg = {
    .enabled      = true,
    .guest_bits   = 64,
    .ttl_us       = DEFAULT_PEB_TTL_US,
    .teb_peb_off  = 0x60,
    .teb_client_id_off = 0x40,
    .peb_image_off = 0x10,
    .peb_ldr_off  = 0x18,
    .ldr_list_off = 0x10,
    .ldr_base_off = 0x30,
    .ldr_size_off = 0x40,
    .ldr_name_off = 0x58
};

static char *dump_dir = NULL;
static char *log_path = NULL;
static char *report_path;
static int report_fd = -1;
static bool report_failed;
static uint64_t report_bytes = 128U << 20;
static uint64_t *report_remaining;
static char *notify_sock_path = NULL;
static int log_fd = -1;
static pid_t host_pid;
static bool fork_child, thread_state;
static gint child_needs_reset;
static void reset_child_state(void);
static GMutex log_mutex;
static gint64 start_us;
static gint sock_err_logged = 0;

static bool dedup_enabled = true;
static uint64_t dedup_limit = 65536;
static uint64_t dedup_entries, dedup_evictions;
static GQueue dedup_lru = G_QUEUE_INIT;
static bool opt_entropy = false;
static bool opt_sha256 = false;
static bool opt_fsync_every = false;
static bool opt_async_write = true;
#ifdef ANCHOR_WITH_ZSTD
static int zstd_level = 3;
#endif
static uint64_t queue_bytes_limit = DEFAULT_QUEUE_BYTES;
static uint64_t history_limit = MAX_PE_IMAGE_SIZE;
static uint64_t write_retries = 1;
static uint64_t retry_ms = 20;
static char *control_path;
static int control_fd = -1;
static struct stat control_stat;
static GThread *control_thread;
static gint control_stopping;
static GRWLock control_gate;

#define STAT_LOAD(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define STAT_ADD(x, amount) ((void)__atomic_fetch_add(&(x), (uint64_t)(amount), __ATOMIC_RELAXED))

static GMutex reg_init_mutex;
static gint regs_initialized = 0;
static GPtrArray *dump_reg_list = NULL;
static GHashTable *reg_by_name = NULL;
static const RegEntry *reg_cs, *reg_cr0, *reg_cr3, *reg_rsp, *reg_fp;
static const RegEntry *reg_gs, *reg_kernel_gs, *reg_fs;

static GMutex callsite_mutex;
static GHashTable *callsite_pool = NULL;

static uint64_t history_bytes;
static GQueue history_lru = G_QUEUE_INIT;

typedef struct {
    PebKey key;
    gint64 timestamp, used;
    GPtrArray *modules;
} PebCacheEntry;

static GMutex peb_cache_mutex;
static PebCacheEntry peb_cache[PEB_CACHE_SLOTS];
static uint64_t peb_walk_total = 0;

static GMutex writer_mutex;
static GCond writer_cond;
static GCond writer_done_cond;
static GQueue writer_queue = G_QUEUE_INIT;
static GThread *writer_thread = NULL;
static gint writer_running = 0;
static gint writer_inflight = 0;
static uint64_t writer_bytes, writer_peak_bytes;
static GMutex submit_mutex;
static GMutex capture_mutex;
static uint64_t capture_serial;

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

static void json_hex_u64(GString *json, uint64_t value)
{
    static const char hex[] = "0123456789abcdef";
    char buffer[20], *p = buffer + sizeof(buffer);
    *--p = '"';
    do {
        *--p = hex[value & 15];
        value >>= 4;
    } while (value);
    *--p = 'x';
    *--p = '0';
    *--p = '"';
    g_string_append_len(json, p, buffer + sizeof(buffer) - p);
}

static bool write_parts(int fd, struct iovec *parts, int count)
{
    while (count) {
        ssize_t n = writev(fd, parts, count);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (!n) errno = EIO; return false; }
        size_t consumed = (size_t)n;
        while (count && consumed >= parts->iov_len) {
            consumed -= parts->iov_len;
            parts++;
            count--;
        }
        if (count) {
            parts->iov_base = (char *)parts->iov_base + consumed;
            parts->iov_len -= consumed;
        }
    }
    return true;
}

static void report_line(const char *json);

static void log_json_line(const char *json_str)
{
    static bool reported_error;
    g_mutex_lock(&log_mutex);
    if (report_fd >= 0) report_line(json_str);
    if (log_fd >= 0) {
        /* One write per line in the usual case, including across a user-mode
         * fork where the processes share an open file description. */
        struct iovec parts[] = { { (void *)json_str, strlen(json_str) }, { (void *)"\n", 1 } };
        if (!write_parts(log_fd, parts, G_N_ELEMENTS(parts)) && !reported_error) {
            fprintf(stderr, "[anchor] Cannot write log %s: %s\n", log_path, strerror(errno));
            reported_error = true;
        }
    } else {
        qemu_plugin_outs(json_str);
        qemu_plugin_outs("\n");
    }
    g_mutex_unlock(&log_mutex);
}

static void json_string_start(GString *json, const char *key)
{
    g_string_append(json, ",\"");
    g_string_append(json, key);
    g_string_append(json, "\":\"");
}

static void json_string(GString *json, const char *key, const char *value)
{
    json_string_start(json, key);
    append_json_escaped(json, value);
    g_string_append_c(json, '"');
}

static bool write_all(int fd, const uint8_t *data, size_t len, size_t *written)
{
    while (len) {
        ssize_t n = write(fd, data, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (!n) errno = EIO;
            return false;
        }
        *written += (size_t)n;
        data += n;
        len -= (size_t)n;
    }
    return true;
}

static bool write_report_header(int fd);

static bool open_report(void)
{
    g_autofree char *dir = g_path_get_dirname(report_path);
    g_autofree char *tmp = g_build_filename(dir, ".anchor-report-XXXXXX", NULL);
    if (g_mkdir_with_parents(dir, 0700) != 0) goto fail;
    /* A user-mode child appends to the same HTML, sharing its byte limit. */
    void *budget = mmap(NULL, sizeof(*report_remaining), PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (budget == MAP_FAILED) goto fail;
    report_remaining = budget;
    *report_remaining = report_bytes;
    report_fd = g_mkstemp_full(tmp, O_WRONLY | O_APPEND | O_CLOEXEC, 0600);
    if (report_fd < 0) goto fail;
    if (!write_report_header(report_fd)) goto fail;
    if (!rename(tmp, report_path)) return true;
fail:
    fprintf(stderr, "[anchor] Cannot open report %s: %s\n", report_path, g_strerror(errno));
    if (report_fd >= 0) {
        close(report_fd);
        report_fd = -1;
        unlink(tmp);
    }
    return false;
}

/* Called under log_mutex. Each record gets a single write in the usual
 * case. Escaping '<' also prevents </script> and HTML comment injection. */
static void report_line(const char *json)
{
    if (report_failed) return;
    static const char open[] = "<script type=\"application/json\" data-anchor>";
    static const char close[] = "</script>\n";
    g_autoptr(GString) escaped = NULL;
    const char *p = json;
    for (const char *end; (end = strchr(p, '<')); p = end + 1) {
        if (!escaped) escaped = g_string_new(NULL);
        g_string_append_len(escaped, p, end - p);
        g_string_append(escaped, "\\u003c");
    }
    if (escaped) {
        g_string_append(escaped, p);
        json = escaped->str;
    }
    struct iovec parts[] = {
        { (void *)open, sizeof(open) - 1 }, { (void *)json, strlen(json) },
        { (void *)close, sizeof(close) - 1 }
    };
    if (!write_parts(report_fd, parts, G_N_ELEMENTS(parts))) {
        fprintf(stderr, "[anchor] Cannot write report %s: %s\n", report_path, g_strerror(errno));
        report_failed = true;
    }
}

/* The writer embeds uncompressed payloads, including only changed ranges
 * of deltas. Keep the temporary base64 buffers bounded even for large PEs. */
static bool embed_dump(const char *name, const uint8_t *data, GArray *spans, size_t payload)
{
    uint64_t left = STAT_LOAD(*report_remaining);
    do {
        if (payload > left) return false;
    } while (!__atomic_compare_exchange_n(report_remaining, &left, left - payload, true,
                                          __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    size_t pos = 0;
    for (guint i = 0; i < spans->len; i++) {
        ByteRange r = g_array_index(spans, ByteRange, i);
        for (size_t rel = 0; rel < r.len; ) {
            size_t len = MIN(r.len - rel, (size_t)(192 << 10));
            g_autoptr(GString) row = g_string_new("{\"event\":\"snapshot_data\"");
            json_string(row, "file", name);
            g_string_append_printf(row, ",\"offset\":%zu,\"data\":\"", pos);
            size_t start = row->len;
            g_string_set_size(row, start + ((len + 2) / 3) * 4);
            int state = 0, save = 0;
            size_t n = g_base64_encode_step(data + r.off + rel, len, FALSE,
                                            row->str + start, &state, &save);
            g_base64_encode_close(FALSE, row->str + start + n, &state, &save);
            g_string_append(row, "\"}");
            g_mutex_lock(&log_mutex);
            report_line(row->str);
            bool ok = !report_failed;
            g_mutex_unlock(&log_mutex);
            if (!ok) return false;
            pos += len;
            rel += len;
        }
    }
    return true;
}

#ifdef ANCHOR_WITH_ZSTD
/* Emit a single stream, including for non-contiguous delta ranges. */
static bool compress_ranges(int fd, const uint8_t *data, const GArray *ranges, size_t *written)
{
    /* A single small delta fits in one bounded output buffer. This avoids
     * allocating a full streaming window for a few bytes or a single page. */
    if (ranges->len == 1) {
        ByteRange r = g_array_index(ranges, ByteRange, 0);
        if (r.len <= SUBCHUNK_SIZE) {
            size_t bound = ZSTD_compressBound(r.len);
            g_autofree uint8_t *out = g_try_malloc(bound);
            if (!out) { errno = ENOMEM; return false; }
            size_t n = ZSTD_compress(out, bound, data + r.off, r.len, zstd_level);
            if (ZSTD_isError(n)) { errno = EIO; return false; }
            return write_all(fd, out, n, written);
        }
    }
    ZSTD_CStream *stream = ZSTD_createCStream();
    if (!stream) { errno = ENOMEM; return false; }
    size_t capacity = ZSTD_CStreamOutSize();
    uint8_t *tmp = g_try_malloc(capacity);
    bool ok = false;
    if (!tmp) { errno = ENOMEM; goto done; }
    if (ZSTD_isError(ZSTD_initCStream(stream, zstd_level))) { errno = EIO; goto done; }
#if ZSTD_VERSION_NUMBER >= 10400
    size_t payload = 0;
    for (guint i = 0; i < ranges->len; i++) payload += g_array_index(ranges, ByteRange, i).len;
    if (ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(stream, payload))) { errno = EIO; goto done; }
#endif
    for (guint i = 0; i < ranges->len; i++) {
        ByteRange r = g_array_index(ranges, ByteRange, i);
        ZSTD_inBuffer in = { data + r.off, r.len, 0 };
        while (in.pos < in.size) {
            ZSTD_outBuffer out = { tmp, capacity, 0 };
            if (ZSTD_isError(ZSTD_compressStream(stream, &out, &in))) { errno = EIO; goto done; }
            if (!write_all(fd, tmp, out.pos, written)) goto done;
        }
    }
    for (;;) {
        ZSTD_outBuffer out = { tmp, capacity, 0 };
        size_t remaining = ZSTD_endStream(stream, &out);
        if (ZSTD_isError(remaining)) { errno = EIO; goto done; }
        if (!write_all(fd, tmp, out.pos, written)) goto done;
        if (!remaining) break;
    }
    ok = true;
done:
    g_free(tmp);
    ZSTD_freeCStream(stream);
    return ok;
}
#endif

static bool write_snapshot(const WriteJob *job, const GArray *ranges, bool sync, size_t *written)
{
    *written = 0;
    int fd = open(job->filepath, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = true;
#ifdef ANCHOR_WITH_ZSTD
    if (job->ac->compress) {
        ok = compress_ranges(fd, job->capture.data, ranges, written);
    } else
#endif
    {
        for (guint i = 0; i < ranges->len && ok; i++) {
            ByteRange r = g_array_index(ranges, ByteRange, i);
            ok = write_all(fd, job->capture.data + r.off, r.len, written);
        }
    }
    if (ok && sync) {
        int rc;
        do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
        ok = rc == 0;
    }
    int error = ok ? 0 : errno;
    if (close(fd) != 0 && !error) error = errno;
    if (error) {
        unlink(job->filepath);
        errno = error;
        return false;
    }
    return true;
}

static guint dump_key_hash(gconstpointer ptr)
{
    const DumpKey *key = ptr;
    return (guint)(key->hash ^ (key->hash >> 32) ^ key->len);
}

static gboolean same_dump_key(gconstpointer lhs, gconstpointer rhs)
{
    const DumpKey *a = lhs, *b = rhs;
    return a->hash == b->hash && a->len == b->len && !g_strcmp0(a->sha256, b->sha256);
}

/* Only the writer or a synchronous submitter with a drained queue mutates
 * the index. The global LRU limits the total across all named streams. */
static void free_stored_dump(gpointer data)
{
    StoredDump *entry = data;
    g_queue_unlink(&dedup_lru, &entry->lru);
    __atomic_store_n(&dedup_entries, dedup_lru.length, __ATOMIC_RELAXED);
    g_free(entry);
}

static void index_dump(GHashTable *table, const DumpKey *key, const char *basename, uint64_t hit)
{
    if (dedup_limit && dedup_lru.length >= dedup_limit) {
        StoredDump *oldest = g_queue_peek_head(&dedup_lru);
        g_hash_table_remove(oldest->table, &oldest->key);
        STAT_ADD(dedup_evictions, 1);
    }
    size_t n = strlen(basename) + 1;
    size_t digest_len = key->sha256 ? strlen(key->sha256) + 1 : 0;
    StoredDump *entry = g_malloc(sizeof(*entry) + n + digest_len);
    *entry = (StoredDump){ .key = *key, .hit = hit, .table = table };
    memcpy(entry->basename, basename, n);
    if (digest_len) {
        memcpy(entry->basename + n, key->sha256, digest_len);
        entry->key.sha256 = entry->basename + n;
    }
    entry->lru.data = entry;
    g_queue_push_tail_link(&dedup_lru, &entry->lru);
    g_hash_table_replace(table, &entry->key, entry);
    __atomic_store_n(&dedup_entries, dedup_lru.length, __ATOMIC_RELAXED);
}

static void finish_dump(WriteJob *job, bool force_sync);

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
        uint64_t len = job->total_bytes;
        finish_dump(job, false);

        g_mutex_lock(&writer_mutex);
        writer_inflight--;
        writer_bytes -= len;
        g_cond_broadcast(&writer_done_cond);
        g_mutex_unlock(&writer_mutex);
    }
    return NULL;
}

static void flush_writer_queue(void)
{
    if (!g_atomic_int_get(&writer_running)) return;
    g_mutex_lock(&writer_mutex);
    while (writer_inflight) g_cond_wait(&writer_done_cond, &writer_mutex);
    g_mutex_unlock(&writer_mutex);
}

/* Never overtake an earlier queued snapshot. Oversized captures are still
 * supported, synchronously, without exceeding the queue's memory budget. */
static void submit_dump_write(WriteJob *job, bool force_sync)
{
    g_mutex_lock(&submit_mutex);
    if (!g_atomic_int_get(&writer_running) || force_sync || job->total_bytes > queue_bytes_limit) {
        flush_writer_queue();
        finish_dump(job, force_sync);
    } else {
        g_mutex_lock(&writer_mutex);
        while (writer_inflight >= MAX_WRITER_QUEUE ||
               writer_bytes > queue_bytes_limit - job->total_bytes) {
            g_cond_wait(&writer_done_cond, &writer_mutex);
        }
        writer_inflight++;
        writer_bytes += job->total_bytes;
        writer_peak_bytes = MAX(writer_peak_bytes, writer_bytes);
        g_queue_push_tail(&writer_queue, job);
        g_cond_signal(&writer_cond);
        g_mutex_unlock(&writer_mutex);
    }
    g_mutex_unlock(&submit_mutex);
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
        fprintf(stderr, "[anchor] pattern must be non-empty even-length hex (max %d bytes)\n",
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
                    "[anchor] wildcard masks in %s must be specified as byte pairs '?" "?'\n",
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
    g_free(re->json_field);
    g_free(re);
}

static void add_register_aliases(void);
static void check_anchor_registers(void);

static void vcpu_init_cb(unsigned int vcpu_index, void *userdata)
{
    (void)userdata;
    if (crypto_slots)
        memset(qemu_plugin_scoreboard_find(crypto_slots, vcpu_index), 0, sizeof(uint64_t) * (CRYPTO_SLOTS + 1));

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
                re->slot = i;
                if (g_hash_table_contains(reg_by_name, re->name)) {
                    free_reg_entry(re);
                    continue;
                }
                if (!should_skip_reg_in_dump(re->name)) {
                    GString *field = g_string_new(",\"");
                    append_json_escaped(field, re->name);
                    g_string_append(field, "\":");
                    re->json_field = g_string_free(field, FALSE);
                    g_ptr_array_add(dump_reg_list, re);
                }
                g_hash_table_insert(reg_by_name, re->name, re);
            }
            add_register_aliases();
        }
        reg_cs = g_hash_table_lookup(reg_by_name, "cs");
        reg_cr0 = g_hash_table_lookup(reg_by_name, "cr0");
        reg_cr3 = g_hash_table_lookup(reg_by_name, "cr3");
        reg_rsp = g_hash_table_lookup(reg_by_name, "rsp");
        reg_fp = g_hash_table_lookup(reg_by_name, peb_cfg.guest_bits == 32 ? "ebp" : "rbp");
        reg_gs = g_hash_table_lookup(reg_by_name, "gs_base");
        reg_kernel_gs = g_hash_table_lookup(reg_by_name, "k_gs_base");
        reg_fs = g_hash_table_lookup(reg_by_name, "fs_base");
        check_anchor_registers();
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
    "dr0", "dr1", "dr2", "dr3", "dr6", "dr7", "pkru", "orig_rax", "orig_eax"
};

static void add_register_aliases(void)
{
    /* Some i386 targets expose only EAX..ESP. An explicit RAX..RSP in a
     * shared 32/64-bit config then reads the zero-extended 32-bit value. */
    for (size_t i = 0; i < 8; i++) {
        const SubRegMap *map = &x86_subreg_table[i];
        RegEntry *narrow = g_hash_table_lookup(reg_by_name, map->alias);
        if (!narrow || g_hash_table_contains(reg_by_name, map->parent)) continue;
        RegEntry *wide = g_new0(RegEntry, 1);
        wide->handle = narrow->handle;
        wide->slot = narrow->slot;
        wide->name = g_strdup(map->parent);
        wide->mask = UINT32_MAX;
        g_hash_table_insert(reg_by_name, wide->name, wide);
    }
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
        alias->slot = parent->slot;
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

static bool read_reg(const RegEntry *entry, RegisterCache *cache, uint64_t *result)
{
    if (!entry) return false;
    uint64_t bit = cache && entry->slot < G_N_ELEMENTS(cache->raw) ?
                   UINT64_C(1) << entry->slot : 0;
    uint64_t value = 0;
    if (bit && (cache->valid & bit)) {
        value = cache->raw[entry->slot];
    } else {
        GByteArray *buf = get_scratch_buffer();
        if (!qemu_plugin_read_register(entry->handle, buf) || !buf->len || buf->len > 8)
            return false;
        memcpy(&value, buf->data, buf->len);
        value = GUINT64_FROM_LE(value);
        if (bit) {
            cache->raw[entry->slot] = value;
            cache->valid |= bit;
        }
    }
    *result = (value >> entry->shift) & entry->mask;
    return true;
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
    EX_LITERAL, EX_IP, EX_REG, EX_SAVED, EX_LOAD, EX_NEG, EX_INVERT, EX_NOT,
    EX_MODULE_BASE, EX_MODULE_SIZE, EX_RVA, EX_PROCESS_BASE, EX_PID, EX_TID,
    EX_ADD, EX_SUB, EX_AND, EX_XOR, EX_OR,
    EX_EQ, EX_NE, EX_LT, EX_LE, EX_GT, EX_GE, EX_ALL, EX_ANY
} ExprOp;

struct Expr {
    ExprOp op;
    uint64_t value;
    char *reg;
    const RegEntry *entry;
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

static ExprOp context_op(const char *text)
{
    static const struct { const char *name; ExprOp op; } names[] = {
        { "module_base", EX_MODULE_BASE }, { "module_size", EX_MODULE_SIZE },
        { "rva", EX_RVA }, { "process_base", EX_PROCESS_BASE },
        { "pid", EX_PID }, { "tid", EX_TID }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(names); i++)
        if (!g_ascii_strcasecmp(text, names[i].name)) return names[i].op;
    return EX_LITERAL;
}

static bool needs_guest_context(const Expr *expr)
{
    return expr && ((expr->op >= EX_MODULE_BASE && expr->op <= EX_TID) ||
                    needs_guest_context(expr->left) || needs_guest_context(expr->right));
}

static void check_register(int id, const char *reg)
{
    if (!strcmp(reg, "rip") || !strcmp(reg, "eip") || !strcmp(reg, "ip") ||
        g_hash_table_contains(reg_by_name, reg)) return;
    fprintf(stderr, "[anchor] warn: anchor #%d register '%s' unavailable on this vCPU\n", id, reg);
}

static void check_expr_registers(int id, Expr *expr)
{
    if (!expr) return;
    if (expr->op == EX_REG) {
        check_register(id, expr->reg);
        expr->entry = g_hash_table_lookup(reg_by_name, expr->reg);
    }
    check_expr_registers(id, expr->left);
    check_expr_registers(id, expr->right);
}

static void check_anchor_registers(void)
{
    for (int i = 0; i < num_anchors; i++) {
        AnchorConfig *ac = &anchors[i];
        check_expr_registers(i, ac->condition);
        check_expr_registers(i, ac->onchange);
        check_expr_registers(i, ac->watch);
        check_expr_registers(i, ac->watchlen);
        for (guint j = 0; ac->saves && j < ac->saves->len; j++) {
            const NamedValue *v = g_ptr_array_index(ac->saves, j);
            check_expr_registers(i, v->expr);
        }
        check_expr_registers(i, ac->dumpva);
        check_expr_registers(i, ac->dumplen);
        for (guint j = 0; ac->values && j < ac->values->len; j++) {
            const NamedValue *v = g_ptr_array_index(ac->values, j);
            check_expr_registers(i, v->expr);
        }
        for (guint j = 0; ac->dumps && j < ac->dumps->len; j++) {
            const DumpStream *d = g_ptr_array_index(ac->dumps, j);
            check_expr_registers(i, d->address);
            check_expr_registers(i, d->length);
        }
        if (ac->selected_regs) {
            ac->selected_entries = g_new(const RegEntry *, g_strv_length(ac->selected_regs));
            for (size_t j = 0; ac->selected_regs[j]; j++) {
                check_register(i, ac->selected_regs[j]);
                ac->selected_entries[j] = g_hash_table_lookup(reg_by_name, ac->selected_regs[j]);
            }
        }
    }
}

static void free_named_value(gpointer ptr)
{
    NamedValue *v = ptr;
    g_free(v->name);
    free_expr(v->expr);
    g_free(v);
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

static bool valid_identifier(const char *name);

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
        if (cursor[0] == '$' && cursor[1] == '{') {
            char *end = strchr(cursor + 2, '}');
            if (!end) { info->error = "unclosed saved name"; return NULL; }
            cursor = end;
            continue;
        }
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
        ExprOp op = context_op(text);
        if (offset) {
            text[len - 1] = '\0';
            node->op = EX_LOAD;
            node->value = width;
            node->left = parse_expr(text + offset, false, depth + 1, info);
            if (!node->left) goto fail;
        } else if (len >= 4 && text[0] == '$' && text[1] == '{' && text[len - 1] == '}') {
            text[len - 1] = '\0';
            if (!valid_identifier(text + 2)) { info->error = "invalid saved name"; goto fail; }
            node->op = EX_SAVED;
            node->reg = g_strdup(text + 2);
        } else if (text[0] == '$' && valid_identifier(text + 1)) {
            node->op = EX_SAVED;
            node->reg = g_strdup(text + 1);
        } else if (op != EX_LITERAL) {
            node->op = op;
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

static uint64_t load_le(const uint8_t *p, size_t width)
{
    uint64_t value = 0;
    memcpy(&value, p, width);
    return GUINT64_FROM_LE(value);
}

static bool guest_range_valid(uint64_t addr, uint64_t len)
{
    return len && addr <= guest_max_addr && len - 1 <= guest_max_addr - addr;
}

static bool read_guest_value(uint64_t addr, size_t width, uint64_t *result)
{
    GByteArray *buf = get_scratch_buffer();
    if (!guest_range_valid(addr, width) || !qemu_plugin_read_memory_vaddr(addr, buf, width) ||
        buf->len < width) return false;
    *result = load_le(buf->data, width);
    return true;
}

static bool eval_expr(const Expr *expr, const GuestContext *ctx, uint64_t *result)
{
    if (expr->op == EX_LITERAL) { *result = expr->value; return true; }
    if (expr->op == EX_IP) { *result = ctx->rip & expr->value; return true; }
    switch (expr->op) {
    case EX_SAVED:
        if (!ctx->input || !(ctx->input->valid & (UINT64_C(1) << expr->value))) return false;
        *result = ctx->input->values[expr->value];
        return true;
    case EX_MODULE_BASE: *result = ctx->base; return ctx->module != NULL;
    case EX_MODULE_SIZE: *result = ctx->module_size; return ctx->module != NULL;
    case EX_RVA: *result = ctx->rva; return ctx->module != NULL;
    case EX_PROCESS_BASE: *result = ctx->image_base; return ctx->image_base != 0;
    case EX_PID: *result = ctx->pid; return ctx->pid != 0;
    case EX_TID: *result = ctx->tid; return ctx->tid != 0;
    default: break;
    }
    if (expr->op == EX_REG) return read_reg(expr->entry, ctx->regs, result);

    uint64_t left = 0, right = 0;
    bool valid = eval_expr(expr->left, ctx, &left);
    if (expr->op == EX_ANY) {
        if (valid && left) { *result = 1; return true; }
        if (!eval_expr(expr->right, ctx, &right)) return false;
        *result = right != 0;
        return valid || right != 0;
    }
    if (!valid) return false;
    if (expr->op == EX_ALL && !left) { *result = 0; return true; }
    if (expr->right && !eval_expr(expr->right, ctx, &right)) return false;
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
    g_free(m->folded);
    g_free(m);
}

static bool is_user_mode(RegisterCache *regs)
{
    if (!system_emulation) return true;
    uint64_t selector, control;
    return read_reg(reg_cs, regs, &selector) && (selector & 3) == 3 &&
           read_reg(reg_cr0, regs, &control) && (control & 1);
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
    size_t width = bits == 32 ? 4 : 8;
    return is_valid_peb_ptr_bits(addr + width - 1, bits) && read_guest_value(addr, width, result);
}

/* The standard TEB/PEB layouts contain adjacent pairs of pointers. Keep
 * a field-by-field fallback for split pages and custom layouts. */
static void read_pointer_pair(uint64_t addr, int bits, uint64_t *first, uint64_t *second)
{
    size_t width = bits == 32 ? 4 : 8;
    GByteArray *buf = get_scratch_buffer();
    if (is_valid_peb_ptr_bits(addr + 2 * width - 1, bits) &&
        qemu_plugin_read_memory_vaddr(addr, buf, 2 * width) && buf->len >= 2 * width) {
        *first = load_le(buf->data, width);
        *second = load_le(buf->data + width, width);
    } else {
        read_guest_ptr_bits(addr, bits, first);
        read_guest_ptr_bits(addr + width, bits, second);
    }
}

/* The immutable address index is also used to annotate up to 4096 PCs per
 * history. Keep non-overlapping intervals sorted by base, even for WOW64. */
static guint module_position(const GPtrArray *mods, uint64_t va)
{
    guint lo = 0, hi = mods->len;
    while (lo < hi) {
        guint mid = lo + (hi - lo) / 2;
        const PebModuleEntry *m = g_ptr_array_index(mods, mid);
        if (m->base <= va) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static const PebModuleEntry *lookup_module_in_array(const GPtrArray *mods, uint64_t va)
{
    guint pos = mods ? module_position(mods, va) : 0;
    if (!pos) return NULL;
    const PebModuleEntry *m = g_ptr_array_index(mods, pos - 1);
    return va - m->base < m->size ? m : NULL;
}

/* Read the changing parts of the TEB on every hit. A cached list of DLLs
 * belongs to a process, whereas ClientId.UniqueThread belongs to one TEB. */
static bool read_peb_root(const RegEntry *segment, int bits, PebRoot *root, GuestContext *ctx)
{
    uint64_t teb, peb, ldr = 0, image = 0;
    bool native = bits == peb_cfg.guest_bits;
    uint64_t peb_off = native ? peb_cfg.teb_peb_off : 0x30;
    uint64_t ldr_off = native ? peb_cfg.peb_ldr_off : 0x0c;
    uint64_t list_off = native ? peb_cfg.ldr_list_off : 0x0c;
    uint64_t id_off = native ? peb_cfg.teb_client_id_off : 0x20;
    uint64_t image_off = native ? peb_cfg.peb_image_off : 0x08;
    uint64_t width = bits == 32 ? 4 : 8;
    if (!read_reg(segment, ctx->regs, &teb) || !is_valid_peb_ptr_bits(teb, bits) ||
        !read_guest_ptr_bits(teb + peb_off, bits, &peb) || !is_valid_peb_ptr_bits(peb, bits))
        return false;

    /* ClientId belongs to the TEB. The loader can still be initializing or
     * tearing down while these IDs and ImageBaseAddress are already valid. */
    if (!ctx->pid && !ctx->tid) {
        uint64_t pid = 0, tid = 0;
        read_pointer_pair(teb + id_off, bits, &pid, &tid);
        if (pid <= UINT32_MAX) ctx->pid = pid;
        if (tid <= UINT32_MAX) ctx->tid = tid;
    }
    if (image_off + width == ldr_off) {
        read_pointer_pair(peb + image_off, bits, &image, &ldr);
    } else {
        read_guest_ptr_bits(peb + image_off, bits, &image);
        read_guest_ptr_bits(peb + ldr_off, bits, &ldr);
    }
    if (!is_valid_peb_ptr_bits(image, bits)) image = 0;
    if (!ctx->image_base) ctx->image_base = image;
    if (!is_valid_peb_ptr_bits(ldr, bits) || !is_valid_peb_ptr_bits(ldr + list_off, bits))
        return false;
    *root = (PebRoot){ .bits = bits, .peb = peb, .head = ldr + list_off, .image_base = image };
    read_pointer_pair(root->head, bits, &root->first, &root->last);
    return is_valid_peb_ptr_bits(root->first, bits);
}

/* Read a normal loader entry in a single guest access. Never allocate a
 * large scratch buffer just because the user supplied sparse offsets. */
static bool read_loader_node(uint64_t entry, int bits, LoaderNode *node)
{
    bool native = bits == peb_cfg.guest_bits;
    size_t width = bits == 32 ? 4 : 8;
    uint64_t base = native ? peb_cfg.ldr_base_off : 0x18;
    uint64_t size = native ? peb_cfg.ldr_size_off : 0x20;
    uint64_t name = native ? peb_cfg.ldr_name_off : 0x2c;
    uint64_t len = MAX(MAX(base + width, size + 4), name + 2 * width);
    if (!is_valid_peb_ptr_bits(entry, bits) || !is_valid_peb_ptr_bits(entry + len - 1, bits))
        return false;
    GByteArray *buf = get_scratch_buffer();
    if (len <= 256 && qemu_plugin_read_memory_vaddr(entry, buf, len) && buf->len >= len) {
        node->next = load_le(buf->data, width);
        node->base = load_le(buf->data + base, width);
        node->size = (uint32_t)load_le(buf->data + size, 4);
        node->lengths = (uint32_t)load_le(buf->data + name, 4);
        node->name_addr = load_le(buf->data + name + width, width);
        return true;
    }
    uint64_t value;
    if (!read_guest_ptr_bits(entry, bits, &node->next) ||
        !read_guest_ptr_bits(entry + base, bits, &node->base) ||
        !read_guest_value(entry + size, 4, &value)) return false;
    node->size = (uint32_t)value;
    node->lengths = read_guest_value(entry + name, 4, &value) ? (uint32_t)value : 0;
    if (!read_guest_ptr_bits(entry + name + width, bits, &node->name_addr)) node->name_addr = 0;
    return true;
}

static const uint8_t *read_loader_name(const LoaderNode *node, int bits)
{
    uint16_t len = (uint16_t)node->lengths;
    if (!len || (len & 1) || len > 512 || len > node->lengths >> 16 ||
        !is_valid_peb_ptr_bits(node->name_addr, bits) ||
        !is_valid_peb_ptr_bits(node->name_addr + len - 1, bits)) return NULL;
    GByteArray *buf = get_scratch_buffer();
    if (!qemu_plugin_read_memory_vaddr(node->name_addr, buf, len) || buf->len < len) return NULL;
    return buf->data;
}

static void add_loader_module(GPtrArray *mods, int bits, uint64_t link, uint64_t entry,
                              const LoaderNode *node)
{
    if (!is_valid_peb_ptr_bits(node->base, bits) || !node->size ||
        !is_valid_peb_ptr_bits(node->base + node->size - 1, bits)) return;
    guint pos = module_position(mods, node->base);
    if (pos) {
        const PebModuleEntry *prev = g_ptr_array_index(mods, pos - 1);
        if (node->base - prev->base < prev->size) return;
    }
    if (pos < mods->len) {
        const PebModuleEntry *next = g_ptr_array_index(mods, pos);
        if (node->base + node->size > next->base) return;
    }
    const uint8_t *raw = read_loader_name(node, bits);
    if (!raw) return;
    /* UNICODE_STRING is length-delimited. Reject an embedded NUL or a
     * truncated surrogate instead of matching a valid-looking prefix. */
    uint16_t len = (uint16_t)node->lengths;
    gunichar2 wide[256];
    memcpy(wide, raw, len);
    for (unsigned i = 0; i < len / 2; i++) wide[i] = GUINT16_FROM_LE(wide[i]);
    glong consumed = 0;
    g_autofree char *name = g_utf16_to_utf8(wide, len / 2, &consumed, NULL, NULL);
    if (!name || consumed != len / 2) return;
    PebModuleEntry *m = g_malloc(sizeof(*m) + len);
    *m = (PebModuleEntry){ .base = node->base, .size = node->size, .bits = bits,
        .entry = entry, .predecessor = link, .successor = node->next,
        .name_len = len, .name = g_steal_pointer(&name) };
    memcpy(m->raw_name, raw, len);
    m->folded = g_utf8_casefold(m->name, -1);
    g_ptr_array_insert(mods, (gint)pos, m);
}

static void walk_loader_list(const PebRoot *root, GPtrArray *mods)
{
    /* The head's first link is already part of the cache key. Checkpoint
     * doubling also stops malformed cycles that do not include the head. */
    uint64_t link = 0, entry = root->first, checkpoint = entry;
    for (unsigned i = 0; i < MAX_PEB_MODULES && entry != root->head; i++) {
        LoaderNode node;
        if (!read_loader_node(entry, root->bits, &node)) break;
        add_loader_module(mods, root->bits, link, entry, &node);
        if (node.next == checkpoint || node.next == root->first || node.next == entry) break;
        link = entry;
        entry = node.next;
        if (!(i & (i + 1))) checkpoint = entry;
    }
}

/* A stable list head does not imply a stable module. Validate both links,
 * range and the actual UTF-16 bytes, including in-place name changes. */
static bool module_current(const PebModuleEntry *m)
{
    uint64_t link;
    LoaderNode node;
    if (m->predecessor && (!read_guest_ptr_bits(m->predecessor, m->bits, &link) ||
                           link != m->entry)) return false;
    if (!read_loader_node(m->entry, m->bits, &node) || node.base != m->base ||
        node.next != m->successor || node.size != m->size ||
        (uint16_t)node.lengths != m->name_len) return false;
    const uint8_t *raw = read_loader_name(&node, m->bits);
    return raw && !memcmp(raw, m->raw_name, m->name_len);
}

/* An unmapped PC may have just acquired a module. Verify the actual ranges
 * without repeatedly converting all DLL names for anonymous/JIT code. */
static bool loader_ranges_current(const PebKey *key, const GPtrArray *mods)
{
    for (unsigned i = 0; i < key->count; i++) {
        const PebRoot *root = &key->roots[i];
        uint64_t entry = root->first;
        for (unsigned j = 0; entry != root->head; j++) {
            LoaderNode node;
            if (j >= MAX_PEB_MODULES || !read_loader_node(entry, root->bits, &node)) return false;
            const PebModuleEntry *m = lookup_module_in_array(mods, node.base);
            if (!m || m->bits != root->bits || m->base != node.base || m->size != node.size ||
                m->entry != entry || m->successor != node.next) return false;
            entry = node.next;
        }
    }
    return true;
}

static bool same_peb_key(const PebKey *a, const PebKey *b)
{
    if (a->cr3 != b->cr3 || a->count != b->count) return false;
    for (unsigned i = 0; i < a->count; i++) {
        const PebRoot *x = &a->roots[i], *y = &b->roots[i];
        if (x->bits != y->bits || x->peb != y->peb || x->head != y->head ||
            x->first != y->first || x->last != y->last || x->image_base != y->image_base)
            return false;
    }
    return true;
}

static GPtrArray *cached_modules(const PebKey *key, uint64_t rip, gint64 now)
{
    GPtrArray *mods = NULL;
    g_mutex_lock(&peb_cache_mutex);
    for (size_t i = 0; i < G_N_ELEMENTS(peb_cache); i++) {
        PebCacheEntry *e = &peb_cache[i];
        if (!e->modules || !same_peb_key(&e->key, key)) continue;
        gint64 age = now - e->timestamp;
        if (age >= 0 && age < peb_cfg.ttl_us) {
            mods = g_ptr_array_ref(e->modules);
            e->used = now;
        }
        break;
    }
    g_mutex_unlock(&peb_cache_mutex);
    if (!mods) return NULL;
    /* Never read the guest under the shared cache lock. A new mapping at
     * a previously missing address must be visible even on the first hit. */
    const PebModuleEntry *hit = lookup_module_in_array(mods, rip);
    if (hit) {
        if (!module_current(hit)) goto stale;
    } else if (is_valid_peb_ptr_bits(rip, peb_cfg.guest_bits) && !loader_ranges_current(key, mods)) {
        goto stale;
    }
    for (unsigned i = 0; i < key->count; i++) {
        uint64_t image = key->roots[i].image_base;
        if (!image) continue;
        const PebModuleEntry *main_image = lookup_module_in_array(mods, image);
        if (!main_image || main_image->base != image ||
            (hit != main_image && !module_current(main_image))) goto stale;
        break;
    }
    return mods;
stale:
    g_ptr_array_unref(mods);
    return NULL;
}

static void cache_modules(const PebKey *key, gint64 now, GPtrArray *mods)
{
    g_mutex_lock(&peb_cache_mutex);
    PebCacheEntry *slot = &peb_cache[0];
    for (size_t i = 0; i < G_N_ELEMENTS(peb_cache); i++) {
        PebCacheEntry *e = &peb_cache[i];
        if (e->modules && e->key.cr3 == key->cr3) {
            slot = e;
            break;
        }
        if (!e->modules || e->used < slot->used) slot = e;
    }
    if (!slot->modules || slot->timestamp <= now) {
        g_clear_pointer(&slot->modules, g_ptr_array_unref);
        *slot = (PebCacheEntry){ .key = *key, .timestamp = now, .used = now };
        if (mods->len) slot->modules = g_ptr_array_ref(mods);
    }
    g_mutex_unlock(&peb_cache_mutex);
}

/* A PID/TID filter, a pending return or an unchanged value can reject a
 * visit without walking any DLLs. Preserve the same TEB and PEB roots for
 * later predicates and for the event if the visit is accepted. */
static void identify_guest(GuestContext *ctx)
{
    if (ctx->identified) return;
    ctx->identified = true;
    if (system_emulation) read_reg(reg_cr3, ctx->regs, &ctx->cr3);
    if (!peb_cfg.enabled) return;
    PebKey *key = &ctx->peb;
    key->cr3 = ctx->cr3 & UINT64_C(0x7ffffffffffff000);
    if (peb_cfg.guest_bits == 64) {
        bool have_gs = read_peb_root(reg_gs, 64, &key->roots[0], ctx);
        if (!have_gs || key->roots[0].first == key->roots[0].head) {
            PebRoot alternate;
            GuestContext ids = { .regs = ctx->regs };
            if (read_peb_root(reg_kernel_gs, 64, &alternate, &ids) &&
                (!have_gs || alternate.first != alternate.head)) {
                key->roots[0] = alternate;
                ctx->pid = ids.pid;
                ctx->tid = ids.tid;
                ctx->image_base = ids.image_base;
                have_gs = true;
            }
        }
        if (have_gs) key->count++;
    }
    if (read_peb_root(reg_fs, 32, &key->roots[key->count], ctx)) key->count++;
}

static void resolve_guest_context(GuestContext *ctx)
{
    if (ctx->resolved) return;
    ctx->resolved = true;
    identify_guest(ctx);
    const PebKey *key = &ctx->peb;
    if (!key->count) return;
    bool cacheable = key->cr3 && peb_cfg.ttl_us > 0;
    gint64 now = cacheable ? g_get_monotonic_time() : 0;
    GPtrArray *mods = cacheable ? cached_modules(key, ctx->rip, now) : NULL;
    if (!mods) {
        STAT_ADD(peb_walk_total, 1);
        mods = g_ptr_array_new_with_free_func(free_peb_module_entry);
        for (unsigned i = 0; i < key->count; i++) walk_loader_list(&key->roots[i], mods);
        if (cacheable) cache_modules(key, now, mods);
    }
    ctx->walks = STAT_LOAD(peb_walk_total);
    ctx->modules = mods;
    const PebModuleEntry *hit = lookup_module_in_array(mods, ctx->rip);
    if (hit) {
        ctx->module = hit->name;
        ctx->module_folded = hit->folded;
        ctx->base = hit->base;
        ctx->module_size = hit->size;
        ctx->rva = ctx->rip - hit->base;
    }
    for (unsigned i = 0; i < key->count; i++) {
        uint64_t image = key->roots[i].image_base;
        if (!image) continue;
        if (!ctx->image_base) ctx->image_base = image;
        const PebModuleEntry *main_image = lookup_module_in_array(mods, image);
        if (main_image && main_image->base == image) {
            ctx->image_base = image;
            ctx->process = main_image->name;
            ctx->process_folded = main_image->folded;
            break;
        }
    }
}

static void clear_hit_state(GuestContext *ctx)
{
    g_clear_pointer(&ctx->input, g_free);
    if (ctx->link_json) g_string_free(g_steal_pointer(&ctx->link_json), TRUE);
    ctx->had_sample = false;
}

static void clear_guest_context(GuestContext *ctx)
{
    clear_hit_state(ctx);
    g_clear_pointer(&ctx->modules, g_ptr_array_unref);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC(GuestContext, clear_guest_context)

static void append_pc(GString *json, uint64_t pc, GPtrArray *modules)
{
    g_string_append(json, "{\"pc\":");
    json_hex_u64(json, pc);
    const PebModuleEntry *m = lookup_module_in_array(modules, pc);
    if (m) {
        json_string(json, "module", m->name);
        g_string_append(json, ",\"rva\":");
        json_hex_u64(json, pc - m->base);
    }
    g_string_append_c(json, '}');
}

/* Walk an actual EBP/RBP chain. Don't turn arbitrary words on the stack
 * into alleged return addresses when frame pointers are absent. */
static void append_callstack(GString *json, const GuestContext *ctx, uint64_t sp, unsigned limit)
{
    unsigned width = peb_cfg.guest_bits == 32 ? 4 : 8;
    uint64_t high = width == 4 ? UINT32_MAX : UINT64_MAX;
    uint64_t fp = 0;
    const char *stop = "limit";
    g_string_append(json, ",\"callstack\":[");
    append_pc(json, ctx->rip, ctx->modules);
    if (!read_reg(reg_fp, ctx->regs, &fp)) stop = "unavailable";
    else for (unsigned i = 1; i < limit; i++) {
        if (!fp) { stop = "end"; break; }
        if (fp < sp || fp > high - (2 * width - 1) || fp % width) {
            stop = "invalid_frame";
            break;
        }
        uint64_t next, ret;
        if (!read_guest_value(fp, width, &next) || !read_guest_value(fp + width, width, &ret)) {
            stop = "unreadable";
            break;
        }
        if (!ret) { stop = "end"; break; }
        g_string_append_c(json, ',');
        append_pc(json, ret, ctx->modules);
        if (!next) { stop = "end"; break; }
        if (next <= fp || next - fp < 2 * width) { stop = "invalid_frame"; break; }
        fp = next;
    }
    g_string_append_c(json, ']');
    json_string(json, "callstack_stop", stop);
}

/* One circular buffer per vCPU, shared by all interested anchors. Follow-up
 * requests keep sequence numbers rather than a private copy of every TB. */
typedef struct {
    uint64_t start, hit, generation;
    GPtrArray *modules;
} TraceRequest;

typedef struct {
    unsigned vcpu, pos;
    uint64_t seq, cr3;
    uint64_t floor[MAX_ANCHORS];
    uint32_t pending;
    GQueue requests[MAX_ANCHORS];
    uint64_t pcs[];
} TraceRing;

typedef struct {
    uint64_t toggled;
    TraceRing *ring;
} TraceSlot;

static unsigned trace_size;
static uint32_t history_anchors;
static bool trace_always;
static struct qemu_plugin_scoreboard *trace_slots;
static GPtrArray *trace_rings;
static GMutex trace_mutex;

static TraceRing *get_ring(unsigned vcpu)
{
    TraceSlot *slot = qemu_plugin_scoreboard_find(trace_slots, vcpu);
    if (!slot->ring) {
        TraceRing *ring = g_malloc0(sizeof(TraceRing) + trace_size * sizeof(uint64_t));
        ring->vcpu = vcpu;
        g_mutex_lock(&trace_mutex);
        g_ptr_array_add(trace_rings, ring);
        g_mutex_unlock(&trace_mutex);
        slot->ring = ring;
    }
    return slot->ring;
}

static void append_blocks(GString *json, const TraceRing *ring, GPtrArray *mods,
                          uint64_t start, uint64_t count)
{
    g_string_append_c(json, '[');
    for (uint64_t i = 0; i < count; i++) {
        if (i) g_string_append_c(json, ',');
        append_pc(json, ring->pcs[(start + i) % trace_size], mods);
    }
    g_string_append_c(json, ']');
}

static void free_trace_request(gpointer data)
{
    TraceRequest *r = data;
    g_clear_pointer(&r->modules, g_ptr_array_unref);
    g_free(r);
}

static void emit_tails(TraceRing *ring, const char *stop)
{
    uint32_t mask = ring->pending;
    while (mask) {
        unsigned id = (unsigned)__builtin_ctz(mask);
        mask &= mask - 1;
        const AnchorConfig *ac = &anchors[id];
        GQueue *queue = &ring->requests[id];
        while (!g_queue_is_empty(queue)) {
            TraceRequest *r = g_queue_peek_head(queue);
            uint64_t n = ring->seq - r->start;
            const char *reason = r->generation != ac->generation ? "reset" : stop;
            if (!reason && n < ac->history_after) break;
            g_queue_pop_head(queue);
            GString *json = g_string_new(NULL);
            g_string_append_printf(json, "{\"event\":\"history_after\",\"schema_version\":2,"
                "\"ts\":%lld,\"anchor\":%u,\"hit\":%llu,\"generation\":%llu,\"vcpu\":%u,"
                "\"complete\":%s,\"history_after\":", (long long)g_get_real_time(), id,
                (unsigned long long)r->hit, (unsigned long long)r->generation, ring->vcpu,
                reason ? "false" : "true");
            append_blocks(json, ring, r->modules, r->start + 1, n);
            if (reason) json_string(json, "reason", reason);
            if (!system_emulation) g_string_append_printf(json, ",\"host_pid\":%d", (int)host_pid);
            g_string_append_c(json, '}');
            log_json_line(json->str);
            g_string_free(json, TRUE);
            free_trace_request(r);
        }
        if (g_queue_is_empty(queue)) ring->pending &= ~(UINT32_C(1) << id);
    }
}

static void close_trace(TraceRing *ring, const char *reason)
{
    if (ring->pending) emit_tails(ring, reason);
    ring->seq = 0;
    ring->pos = 0;
    memset(ring->floor, 0, sizeof(ring->floor));
}

/* A zero-initialized scoreboard starts on for history-before, off for
 * tails alone. No control thread ever touches a vCPU's scoreboard. */
static void set_tracing(unsigned vcpu, bool enabled)
{
    qemu_plugin_u64_set(qemu_plugin_scoreboard_u64(trace_slots), vcpu,
                        enabled != (history_anchors != 0));
}

static void record_tb(unsigned vcpu, void *pc)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    if (control_fd >= 0) g_rw_lock_reader_lock(&control_gate);
    TraceRing *ring = get_ring(vcpu);
    if (system_emulation) {
        uint64_t cr3 = 0;
        read_reg(reg_cr3, NULL, &cr3);
        cr3 &= UINT64_C(0x7ffffffffffff000);
        if (ring->cr3 != cr3) {
            close_trace(ring, "address_space_changed");
            ring->cr3 = cr3;
        }
    }
    if (ring->pending && control_fd >= 0) emit_tails(ring, NULL);
    ring->seq++;
    if (++ring->pos == trace_size) ring->pos = 0;
    ring->pcs[ring->pos] = (uintptr_t)pc;
    if (ring->pending) emit_tails(ring, NULL);
    if (!trace_always && !ring->pending && !(STAT_LOAD(active_anchors) & history_anchors))
        set_tracing(vcpu, false);
    if (control_fd >= 0) g_rw_lock_reader_unlock(&control_gate);
}

static void capture_history(GString *json, const AnchorConfig *ac, const GuestContext *ctx,
                            unsigned vcpu, uint64_t hit)
{
    TraceRing *ring = get_ring(vcpu);
    if (ac->history) {
        uint64_t seen = ring->seq - ring->floor[ac->id];
        uint64_t count = seen ? MIN(seen - 1, ac->history) : 0;
        g_string_append(json, ",\"history\":");
        append_blocks(json, ring, ctx->modules, ring->seq - count, count);
    }
    if (ac->history_after) {
        if (!trace_always && !ring->pending) {
            ring->cr3 = ctx->cr3 & UINT64_C(0x7ffffffffffff000);
            set_tracing(vcpu, true);
        }
        TraceRequest *r = g_new0(TraceRequest, 1);
        *r = (TraceRequest){ ring->seq, hit, ac->generation,
                             ctx->modules ? g_ptr_array_ref(ctx->modules) : NULL };
        g_queue_push_tail(&ring->requests[ac->id], r);
        ring->pending |= UINT32_C(1) << ac->id;
        g_string_append_printf(json, ",\"history_after_requested\":%u", ac->history_after);
    }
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
    if (!guest_range_valid(base_va, 0x40) || !qemu_plugin_read_memory_vaddr(base_va, dos, 0x40) || dos->len < 0x40) {
        return false;
    }
    if (dos->data[0] != 'M' || dos->data[1] != 'Z') {
        return false;
    }
    uint32_t e_lfanew = 0;
    memcpy(&e_lfanew, dos->data + 0x3c, sizeof(uint32_t));
    e_lfanew = GUINT32_FROM_LE(e_lfanew);
    if (e_lfanew < 0x40 || e_lfanew > 0x100000 || !guest_range_valid(base_va, (uint64_t)e_lfanew + 0x60)) {
        return false;
    }

    GByteArray *nth = get_scratch_buffer();
    if (!qemu_plugin_read_memory_vaddr(base_va + e_lfanew, nth, 0x60) || nth->len < 0x60) {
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

static void append_hex_bytes(GString *json, const uint8_t *bytes, size_t size)
{
    static const char digits[] = "0123456789abcdef";
    size_t off = json->len;
    g_string_set_size(json, off + size * 2);
    char *dst = json->str + off;
    for (size_t i = 0; i < size; i++) {
        *dst++ = digits[bytes[i] >> 4];
        *dst++ = digits[bytes[i] & 15];
    }
}

/* The last read chunk often contains a changing footer. Save the library's
 * streaming state just before it, and clone it only for a verified prefix. */
static size_t digest_prefix_len(size_t len)
{
    return len >= 3 * CHUNK_SIZE ? (len - 1) / CHUNK_SIZE * CHUNK_SIZE : 0;
}

#ifdef ANCHOR_WITH_OPENSSL
/* Loading libcrypto eagerly costs more than a short trace. Resolve only
 * the ABI matching the build headers. Only the serialized writer opens it,
 * and all snapshots are released before the plugin closes the handle. */
static struct {
    void *handle;
    bool tried;
    __typeof__(&EVP_MD_CTX_new) create;
    __typeof__(&EVP_MD_CTX_free) destroy;
    __typeof__(&EVP_MD_CTX_copy_ex) copy;
    __typeof__(&EVP_sha256) sha256;
    __typeof__(&EVP_DigestInit_ex) init;
    __typeof__(&EVP_DigestUpdate) update;
    __typeof__(&EVP_DigestFinal_ex) finish;
} crypto;

static bool load_crypto(void)
{
    if (crypto.tried) return crypto.handle != NULL;
    crypto.tried = true;
#ifdef OPENSSL_SHLIB_VERSION
    const char *name = "libcrypto.so." G_STRINGIFY(OPENSSL_SHLIB_VERSION);
#else
    const char *name = "libcrypto.so.1.1";
#endif
    void *handle = dlopen(name, RTLD_LOCAL | RTLD_NOW);
    if (!handle) return false;
#define LOAD_EVP(field, fn) crypto.field = (__typeof__(&fn))dlsym(handle, #fn)
    LOAD_EVP(create, EVP_MD_CTX_new);
    LOAD_EVP(destroy, EVP_MD_CTX_free);
    LOAD_EVP(copy, EVP_MD_CTX_copy_ex);
    LOAD_EVP(sha256, EVP_sha256);
    LOAD_EVP(init, EVP_DigestInit_ex);
    LOAD_EVP(update, EVP_DigestUpdate);
    LOAD_EVP(finish, EVP_DigestFinal_ex);
#undef LOAD_EVP
    if (!crypto.create || !crypto.destroy || !crypto.copy || !crypto.sha256 ||
        !crypto.init || !crypto.update || !crypto.finish) {
        dlclose(handle);
        return false;
    }
    crypto.handle = handle;
    return true;
}
#endif

static DigestState *copy_digest(const DigestState *src)
{
#ifdef ANCHOR_WITH_OPENSSL
    DigestState *copy = crypto.create();
    if (copy && crypto.copy(copy, src) == 1) return copy;
    crypto.destroy(copy);
    return NULL;
#else
    return g_checksum_copy(src);
#endif
}

static void free_digest(DigestState *state)
{
    if (!state) return;
#ifdef ANCHOR_WITH_OPENSSL
    crypto.destroy(state);
#else
    g_checksum_free(state);
#endif
}

static char *capture_sha256(const uint8_t *data, size_t len, SharedCapture *cache)
{
    size_t prefix = cache ? digest_prefix_len(len) : 0;
#ifdef ANCHOR_WITH_OPENSSL
    if (len >= SUBCHUNK_SIZE && load_crypto()) {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int size = 0;
        bool resume = prefix && cache->sha_prefix;
        DigestState *ctx = resume ? copy_digest(cache->sha_prefix) : crypto.create();
        bool ok = ctx != NULL;
        if (ok && !resume) {
            ok = crypto.init(ctx, crypto.sha256(), NULL) == 1;
            if (ok && prefix) {
                ok = crypto.update(ctx, data, prefix) == 1;
                if (ok) cache->sha_prefix = copy_digest(ctx);
            }
        }
        ok = ok && crypto.update(ctx, data + prefix, len - prefix) == 1 &&
             crypto.finish(ctx, digest, &size) == 1;
        free_digest(ctx);
        if (ok && size == 32) {
            GString *hex = g_string_sized_new(64);
            append_hex_bytes(hex, digest, size);
            return g_string_free(hex, FALSE);
        }
    }
#else
    if (prefix) {
        if (!cache->sha_prefix) {
            cache->sha_prefix = g_checksum_new(G_CHECKSUM_SHA256);
            g_checksum_update(cache->sha_prefix, data, prefix);
        }
        g_autoptr(GChecksum) ctx = copy_digest(cache->sha_prefix);
        g_checksum_update(ctx, data + prefix, len - prefix);
        return g_strdup(g_checksum_get_string(ctx));
    }
#endif
    return g_compute_checksum_for_data(G_CHECKSUM_SHA256, data, len);
}

static double entropy_from_counts(const uint32_t *counts, size_t len)
{
    double ent = 0.0;
    double inv_total = 1.0 / (double)len;
    for (unsigned i = 0; i < 256; i++) {
        if (counts[i]) {
            double p = (double)counts[i] * inv_total;
            ent -= p * log2(p);
        }
    }
    return ent;
}

static double calc_buffer_entropy(const uint8_t data[], size_t len, SharedCapture *cache)
{
    if (!len) return 0.0;
    if (cache && cache->histogram) return entropy_from_counts(cache->histogram, len);
    /* Independent counters break the dependency chain for long runs of
     * the same byte. A capture is bounded well below UINT32_MAX. */
    uint32_t hist[4][256] = { 0 };
    size_t pos = 0;
    for (; pos + 4 <= len; pos += 4) {
        hist[0][data[pos]]++;
        hist[1][data[pos + 1]]++;
        hist[2][data[pos + 2]]++;
        hist[3][data[pos + 3]]++;
    }
    for (; pos < len; pos++) hist[0][data[pos]]++;
    for (unsigned i = 0; i < 256; i++) hist[0][i] += hist[1][i] + hist[2][i] + hist[3][i];
    if (cache && len >= 3 * CHUNK_SIZE) cache->histogram = g_memdup2(hist[0], sizeof(hist[0]));
    return entropy_from_counts(hist[0], len);
}

static void record_zero_hole(Capture *res, size_t off, size_t len)
{
    if (res->holes_count < MAX_RECORDED_HOLES) {
        res->holes[res->holes_count] = (ByteRange){ off, len };
    }
    res->holes_count++;
    res->holes_bytes += len;
}

/* Bit i is one for an unreadable guest page. The first and last pages
 * may be partial. Keep all bits even if the short zero_holes list fills. */
static void mark_unreadable(Capture *c, size_t offset, bool to_end)
{
    size_t first = (offset + c->first_offset) / PAGE_SIZE_FALLBACK;
    if (!c->unreadable) c->unreadable = g_malloc0((c->page_count + 7) / 8);
    size_t end = to_end ? c->page_count : first + 1;
    for (size_t i = first; i < end; i++) c->unreadable[i / 8] |= (uint8_t)(1U << (i % 8));
}

static void append_page_map(GString *json, const Capture *c)
{
    if (!c->page_count) return;
    size_t len = (c->page_count + 7) / 8;
    uint8_t *zeros = c->unreadable ? NULL : g_malloc0(len);
    g_autofree char *map = g_base64_encode(c->unreadable ? c->unreadable : zeros, len);
    g_free(zeros);
    g_string_append_printf(json, ",\"page_map\":{\"page_size\":%d,\"first_offset\":%zu,"
                           "\"count\":%zu,\"unreadable\":\"%s\"}",
                           PAGE_SIZE_FALLBACK, c->first_offset, c->page_count, map);
}

/* Probe large runs first. On failure subdivide only the failed run, down to
 * guest page boundaries. A completely inaccessible range never becomes a
 * successful dump of zeros. */
static bool capture_guest_memory(uint64_t va, size_t total, HolePolicy policy,
                                 Capture *res, uint8_t *prior, bool compact)
{
    if (!guest_range_valid(va, total)) return false;
    res->first_offset = va & (PAGE_SIZE_FALLBACK - 1);
    res->page_count = (res->first_offset + total + PAGE_SIZE_FALLBACK - 1) / PAGE_SIZE_FALLBACK;
    /* Avoid an extra full copy for large contiguous regions. Limit the
     * speculative read so a sparse 512 MiB range stays cheap to probe. */
    if (!prior && total > CHUNK_SIZE && total <= DIRECT_READ_LIMIT) {
        uint8_t *data = g_try_malloc(total);
        if (!data) return false;
        g_autoptr(GByteArray) direct = g_byte_array_new_take(data, total);
        g_byte_array_set_size(direct, 0);
        if (qemu_plugin_read_memory_vaddr(va, direct, total) && direct->len >= total) {
            res->data = g_byte_array_free(g_steal_pointer(&direct), FALSE);
            res->len = res->read_len = total;
            return true;
        }
    }
    g_autoptr(GByteArray) buf = g_byte_array_new();
    g_autoptr(GByteArray) patch = NULL;
    size_t offset = 0, chunk_end = 0, sub_end = 0;
    while (offset < total) {
        size_t page_left = PAGE_SIZE_FALLBACK - ((va + offset) & (PAGE_SIZE_FALLBACK - 1));
        size_t request;
        if (offset >= chunk_end) {
            chunk_end = MIN(total, offset + CHUNK_SIZE);
            request = chunk_end - offset;
        } else if (offset >= sub_end) {
            sub_end = MIN(chunk_end, offset + SUBCHUNK_SIZE);
            request = sub_end - offset;
        } else {
            request = MIN(sub_end - offset, page_left);
        }
        g_byte_array_set_size(buf, 0);
        if (!qemu_plugin_read_memory_vaddr(va + offset, buf, request) || buf->len < request) {
            if (request > page_left) {
                if (request <= SUBCHUNK_SIZE) sub_end = offset + request;
                continue;
            }
            bool stop = policy == HOLES_LEGACY && (!res->len || offset + request - res->len >= (16U << 20));
            mark_unreadable(res, offset, stop);
            offset += request;
            if (stop) break;
            continue;
        }
        /* Compare every byte, even with dedup enabled. Keep one different
         * chunk for the writer. A second difference or a hole falls back to
         * a private buffer, using only data already read during this visit. */
        if (!res->data && prior && offset == res->len) {
            bool equal = !memcmp(prior + offset, buf->data, request);
            if (equal || (compact && !patch)) {
                if (!equal) {
                    res->patch_offset = offset;
                    patch = buf;
                    buf = g_byte_array_new();
                }
                offset += request;
                if (!patch) res->verified_prefix = offset;
                res->len = res->read_len = offset;
                continue;
            }
        }
        if (!res->data && !offset && request == total) {
            res->data = g_byte_array_free(g_steal_pointer(&buf), FALSE);
            res->len = res->read_len = total;
            return true;
        }
        if (!res->data) {
            res->data = g_try_malloc0(total);
            if (!res->data) return false;
            if (res->len) memcpy(res->data, prior, res->len);
            if (patch) {
                memcpy(res->data + res->patch_offset, patch->data, patch->len);
                g_clear_pointer(&patch, g_byte_array_unref);
            }
        }
        if (offset > res->len) record_zero_hole(res, res->len, offset - res->len);
        memcpy(res->data + offset, buf->data, request);
        res->read_len += request;
        offset += request;
        res->len = offset;
    }
    if (!res->read_len) return false;
    if (!res->data) {
        if (res->len == total) {
            res->data = prior;
            res->patch = g_steal_pointer(&patch);
            return true;
        }
        /* A readable prefix was followed by an inaccessible tail. */
        res->data = g_try_malloc0(policy == HOLES_ZERO ? total : res->len);
        if (!res->data) return false;
        memcpy(res->data, prior, res->len);
        if (patch) memcpy(res->data + res->patch_offset, patch->data, patch->len);
    }
    if (res->len < total) {
        if (policy == HOLES_ZERO) {
            record_zero_hole(res, res->len, total - res->len);
            res->len = total;
        } else {
            /* A trimmed buffer must not hide a large allocation from the queue. */
            uint8_t *smaller = g_try_realloc(res->data, res->len);
            if (smaller) res->data = smaller;
        }
    }
    return true;
}

static void release_capture(SharedCapture *shared, uint8_t *data)
{
    if (shared) {
        g_mutex_lock(&capture_mutex);
        bool last = --shared->refs == 0;
        if (last && shared->stream) shared->stream->latest = NULL;
        g_mutex_unlock(&capture_mutex);
        if (!last) return;
        free_digest(shared->sha_prefix);
        g_free(shared->histogram);
        g_free(shared);
    }
    g_free(data);
}

/* Multiple named dumps can request exactly the same range in one event.
 * Share only the immutable payload. Each stream still owns its validity
 * map, files, deduplication index, checkpoints and comparison history. */
static bool share_sibling(WriteJob *job, WriteJob *earlier)
{
    for (WriteJob *other = earlier; other; other = other->next) {
        Capture *src = &other->capture;
        if (!src->data || other->va != job->va || other->req_len != job->req_len) continue;
        if (!src->shared) {
            src->shared = g_new(SharedCapture, 1);
            *src->shared = (SharedCapture){ .refs = 2, .len = src->len, .data = src->data };
        } else {
            g_mutex_lock(&capture_mutex);
            src->shared->refs++;
            g_mutex_unlock(&capture_mutex);
        }
        job->capture = *src;
        if (src->unreadable)
            job->capture.unreadable = g_memdup2(src->unreadable, (src->page_count + 7) / 8);
        STAT_ADD(job->ac->stats.bytes_reused, src->len);
        return true;
    }
    return false;
}

/* A delayed writer must never displace a newer capture made by a vCPU.
 * Patches always refer to one complete immutable buffer, never a chain. */
static void publish_capture(WriteJob *job, SharedCapture *basis)
{
    DumpStream *stream = job->stream;
    Capture *c = &job->capture;
    c->shared = g_new(SharedCapture, 1);
    *c->shared = (SharedCapture){ .refs = 1, .len = c->len, .data = c->data };
    g_mutex_lock(&capture_mutex);
    c->shared->serial = ++capture_serial;
    if (!basis || stream->latest == basis) {
        if (stream->latest) stream->latest->stream = NULL;
        stream->latest = c->shared;
        c->shared->stream = stream;
    }
    g_mutex_unlock(&capture_mutex);
}

static bool materialize_patch(WriteJob *job)
{
    Capture *c = &job->capture;
    g_autoptr(GByteArray) patch = g_steal_pointer(&c->patch);
    SharedCapture *basis = c->shared;
    size_t end = c->patch_offset + patch->len;
    uint8_t *copy = g_try_malloc(c->len);
    if (!copy) return false;
    memcpy(copy, basis->data, c->patch_offset);
    memcpy(copy + c->patch_offset, patch->data, patch->len);
    memcpy(copy + end, basis->data + end, c->len - end);
    c->data = copy;
    publish_capture(job, basis);
    /* Only the serialized writer uses analysis state. The original owner
     * can still be waiting for submission, in which case there is no cache. */
    if (basis->sha_prefix && c->verified_prefix >= digest_prefix_len(c->len))
        c->shared->sha_prefix = copy_digest(basis->sha_prefix);
    if (basis->histogram) {
        uint32_t *counts = g_memdup2(basis->histogram, 256 * sizeof(uint32_t));
        for (size_t i = c->patch_offset; i < end; i++) {
            if (basis->data[i] == copy[i]) continue;
            counts[basis->data[i]]--;
            counts[copy[i]]++;
        }
        c->shared->histogram = counts;
    }
    release_capture(basis, basis->data);
    return true;
}

static bool capture_payload(WriteJob *job)
{
    DumpStream *stream = job->stream;
    Capture *c = &job->capture;
    if (job->req_len < CHUNK_SIZE || !(dedup_enabled || job->ac->diff || opt_sha256 || opt_entropy))
        return capture_guest_memory(job->va, job->req_len, job->ac->holes, c, NULL, false);

    /* Hold the reference, never the lock, across guest memory accesses. */
    g_mutex_lock(&capture_mutex);
    SharedCapture *prior = stream->latest;
    if (prior && prior->len == job->req_len) prior->refs++;
    else prior = NULL;
    g_mutex_unlock(&capture_mutex);

    /* A plain writer can usually drain faster than copying the patch into
     * a full buffer. Reserve this path for expensive background processing. */
    if (prior) c->compared_to = prior->serial;
    bool compact = prior && (opt_sha256 || opt_entropy || job->ac->compress) &&
                   job->req_len >= 3 * CHUNK_SIZE && !job->ac->dumps &&
                   g_atomic_int_get(&writer_running) && job->req_len <= queue_bytes_limit &&
                   !job->ac->pause_on_hit && !job->ac->exit_on_hit;
    bool ok = capture_guest_memory(job->va, job->req_len, job->ac->holes, c,
                                   prior ? prior->data : NULL, compact);
    if (prior && c->data == prior->data) {
        c->shared = prior;
        if (c->patch) STAT_ADD(job->ac->stats.compact_captures, 1);
        else STAT_ADD(job->ac->stats.bytes_reused, c->len);
        return true;
    }
    if (prior) release_capture(prior, prior->data);
    if (ok && c->len == job->req_len) publish_capture(job, NULL);
    return ok;
}

static void append_ranges(GString *json, const char *name, const ByteRange *ranges, size_t count)
{
    g_string_append_printf(json, ",\"%s\":[", name);
    for (size_t i = 0; i < count; i++) {
        g_string_append_printf(json, "%s{\"off\":%zu,\"len\":%zu}",
                               i ? "," : "", ranges[i].off, ranges[i].len);
    }
    g_string_append_c(json, ']');
}

static void append_decimal(GString *json, const char *name, double value)
{
    char buf[G_ASCII_DTOSTR_BUF_SIZE];
    g_ascii_formatd(buf, sizeof(buf), "%.4f", value);
    g_string_append_printf(json, ",\"%s\":%s", name, buf);
}

static void clear_snapshot(Snapshot *prev)
{
    history_bytes -= prev->len;
    if (prev->data) g_queue_unlink(&history_lru, &prev->lru);
    g_free(prev->unreadable);
    release_capture(prev->shared, prev->data);
    g_free(prev->path);
    g_free(prev->sha256);
    *prev = (Snapshot){ 0 };
}

static void reset_stream(DumpStream *stream)
{
    clear_snapshot(&stream->prev);
    if (stream->seen) g_hash_table_remove_all(stream->seen);
    stream->since_full = 0;
}

static void clear_stream(DumpStream *stream)
{
    /* A sibling may retain this payload after the stream itself is freed. */
    if (stream->latest) stream->latest->stream = NULL;
    stream->latest = NULL;
    clear_snapshot(&stream->prev);
    g_clear_pointer(&stream->seen, g_hash_table_destroy);
}

static void free_stream(gpointer ptr)
{
    DumpStream *d = ptr;
    clear_stream(d);
    free_expr(d->address);
    free_expr(d->length);
    g_free(d->name);
    g_free(d);
}

/* Only the writer or a synchronous submitter with a drained queue touches
 * the LRU. An evicted stream restarts with a full image. */
static void remember_snapshot(WriteJob *job, const char *path, uint64_t hit,
                              uint64_t hash, const char *sha256, double entropy)
{
    AnchorConfig *ac = job->ac;
    Capture *c = &job->capture;
    Snapshot *prev = &job->stream->prev;
    if (ac->diff == DIFF_OFF && !(dedup_enabled && (opt_sha256 || opt_entropy))) return;
    clear_snapshot(prev);
    /* A reset also clears history. There is no consumer after the final hit. */
    if (job->hit == ac->max_count || c->len > history_limit) return;
    while (history_bytes > history_limit - c->len) {
        Snapshot *oldest = g_queue_peek_head(&history_lru);
        if (!oldest) return;
        clear_snapshot(oldest);
    }
    *prev = (Snapshot){
        .va = job->va, .cr3 = job->cr3, .hit = hit, .sample_hit = job->hit, .xxh64 = hash,
        .len = c->len, .data = g_steal_pointer(&c->data),
        .shared = g_steal_pointer(&c->shared),
        .path = g_strdup(path), .sha256 = g_strdup(sha256), .entropy = entropy,
        .unreadable = g_steal_pointer(&c->unreadable), .page_count = c->page_count
    };
    prev->lru.data = prev;
    g_queue_push_tail_link(&history_lru, &prev->lru);
    history_bytes += c->len;
}

/* Bit i corresponds to byte i. The scalar tail never reads past either
 * snapshot. Hosts without SSE2 use it for the whole range. */
static inline unsigned difference_mask(const uint8_t *a, const uint8_t *b, size_t len)
{
#ifdef __SSE2__
    if (len == 16) {
        __m128i left = _mm_loadu_si128((const __m128i *)a);
        __m128i right = _mm_loadu_si128((const __m128i *)b);
        return (unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(left, right)) ^ 0xffffU;
    }
#endif
    unsigned mask = 0;
    for (size_t i = 0; i < len; i++) mask |= (unsigned)(a[i] != b[i]) << i;
    return mask;
}

/* Page ranges are complete because they are the index for a .delta file.
 * Byte-level differences are a bounded diagnostic preview. */
static size_t changed_ranges(const Snapshot *prev, const Capture *c, size_t begin, size_t stop_at,
                             GArray *pages, GString *json)
{
    size_t changed = 0, modified = 0, runs = 0, end = 0;
    ByteRange bytes[MAX_MODIFIED_RANGES];
    /* A partially verified page still belongs to the on-disk delta. */
    begin -= begin % PAGE_SIZE_FALLBACK;
    for (size_t off = begin; off < stop_at; off += PAGE_SIZE_FALLBACK) {
        size_t len = MIN((size_t)PAGE_SIZE_FALLBACK, c->len - off);
        if (!memcmp(prev->data + off, c->data + off, len)) continue;
        changed += len;
        for (size_t i = off; i < off + len; i += 16) {
            unsigned mask = difference_mask(prev->data + i, c->data + i, MIN(16, off + len - i));
            if (!mask) continue;
            modified += (unsigned)__builtin_popcount(mask);
            if (runs > MAX_MODIFIED_RANGES) {
                /* Count 0->1 transitions, carrying a run across vectors and
                 * page boundaries even after the diagnostic preview fills. */
                unsigned starts = mask & ~((mask << 1) | (unsigned)(end == i));
                runs += (unsigned)__builtin_popcount(starts);
                end = i + 32 - (unsigned)__builtin_clz(mask);
                continue;
            }
            while (mask) {
                unsigned start = (unsigned)__builtin_ctz(mask);
                /* mask is at most 16 bits, so bit 16 always terminates a run. */
                unsigned stop = (unsigned)__builtin_ctz(~mask & (~0U << start));
                if (!runs || i + start != end) {
                    if (runs < MAX_MODIFIED_RANGES) bytes[runs] = (ByteRange){ i + start, 0 };
                    runs++;
                }
                if (runs <= MAX_MODIFIED_RANGES) bytes[runs - 1].len += stop - start;
                end = i + stop;
                mask &= ~0U << stop;
            }
        }
        if (pages->len) {
            ByteRange *last = &g_array_index(pages, ByteRange, pages->len - 1);
            if (last->off + last->len == off) {
                last->len += len;
                continue;
            }
        }
        ByteRange r = { off, len };
        g_array_append_val(pages, r);
    }
    g_string_append_printf(json, ",\"modified_bytes\":%zu,\"modified_ranges_count\":%zu",
                           modified, runs);
    append_ranges(json, "modified_ranges", runs ? bytes : NULL, MIN(runs, MAX_MODIFIED_RANGES));
    if (runs > MAX_MODIFIED_RANGES) g_string_append(json, ",\"modified_ranges_truncated\":true");
    return changed;
}

static void process_dump(WriteJob *job, bool force_sync)
{
    AnchorConfig *ac = job->ac;
    Capture *c = &job->capture;
    GString *json = job->json;
    DumpStream *stream = job->stream;
    Snapshot *prev = &stream->prev;
    bool comparable = prev->data && prev->va == job->va &&
                      prev->cr3 == job->cr3 && prev->len == c->len;
    /* The writer can lag several visits behind a vCPU. Only skip bytes
     * compared to this exact previous payload, never just the same VA. */
    bool checked = comparable && prev->shared && c->compared_to &&
                   c->compared_to == prev->shared->serial;
    size_t begin = checked ? c->verified_prefix : 0;
    size_t stop_at = checked && c->patch ? c->patch_offset + c->patch->len : c->len;
    bool relative_to_prev = checked && c->patch;
    if (c->patch && !materialize_patch(job)) {
        STAT_ADD(ac->stats.write_errors, 1);
        g_string_append_printf(json, ",\"captured_len\":%zu,\"read_len\":%zu,\"dumped_len\":0,"
                               "\"stored_len\":0,\"stored\":false,\"dump_error\":\"allocation_failed\"",
                               c->len, c->read_len);
        return;
    }
    bool same = comparable && !relative_to_prev &&
                (prev->data == c->data || !memcmp(prev->data + begin, c->data + begin, c->len - begin));
    SharedCapture *shared = c->shared;
    uint64_t hash;
    g_autofree char *sha256 = NULL;
    double entropy = 0;
    if (shared && shared->analyzed) {
        hash = shared->hash;
        if (opt_sha256) sha256 = g_strdup(shared->sha256);
        entropy = shared->entropy;
    } else {
        hash = same ? prev->xxh64 : calc_xxh64(c->data, c->len, 0);
        if (opt_sha256)
            sha256 = same ? g_strdup(prev->sha256) : capture_sha256(c->data, c->len, shared);
        if (opt_entropy) entropy = same ? prev->entropy : calc_buffer_entropy(c->data, c->len, shared);
        if (shared) {
            shared->hash = hash;
            shared->entropy = entropy;
            if (sha256) g_strlcpy(shared->sha256, sha256, sizeof(shared->sha256));
            shared->analyzed = true;
        }
    }

    g_string_append_printf(json, ",\"captured_len\":%zu,\"read_len\":%zu,\"xxh64\":\"0x%016llx\"",
                           c->len, c->read_len, (unsigned long long)hash);
    if (sha256) json_string(json, "sha256", sha256);
    if (opt_entropy) append_decimal(json, "entropy", entropy);
    if (job->pe) {
        g_string_append_printf(json,
            ",\"pe\":{\"magic\":\"0x%x\",\"machine\":\"0x%x\",\"sections\":%u,"
            "\"subsystem\":%u,\"size_of_image\":%zu",
            job->magic, job->machine, job->sections, job->subsystem, job->req_len);
        if (opt_entropy) append_decimal(json, "entropy", entropy); /* legacy path */
        g_string_append_c(json, '}');
    }
    if (c->holes_count) {
        g_string_append_printf(json, ",\"zero_holes_count\":%zu,\"zero_holes_bytes\":%zu",
                               c->holes_count, c->holes_bytes);
        if (c->holes_count > MAX_RECORDED_HOLES)
            g_string_append(json, ",\"zero_holes_truncated\":true");
        append_ranges(json, "zero_holes", c->holes, MIN(c->holes_count, MAX_RECORDED_HOLES));
    }

    g_autoptr(GArray) spans = g_array_new(FALSE, FALSE, sizeof(ByteRange));
    size_t payload = c->len;
    bool checkpoint = ac->full_every && (!comparable || stream->since_full >= ac->full_every);
    bool delta = ac->diff == DIFF_PAGES && comparable && !checkpoint;
    if (checkpoint) g_string_append(json, ",\"checkpoint\":true");
    if (comparable && ac->diff != DIFF_OFF) {
        bool change = prev->page_count != c->page_count ||
                      !!prev->unreadable != !!c->unreadable ||
                      (prev->unreadable && memcmp(prev->unreadable, c->unreadable,
                                                (c->page_count + 7) / 8));
        if (change) g_string_append(json, ",\"page_map_changed\":true");
    }
    if (ac->diff != DIFF_OFF) {
        if (comparable) {
            size_t changed = changed_ranges(prev, c, begin, same ? 0 : stop_at, spans, json);
            g_string_append_printf(json, ",\"base_hit\":%llu,\"changed_bytes\":%zu,"
                                   "\"changed_pages\":%zu,\"page_size\":%d",
                                   (unsigned long long)prev->hit, changed,
                                   (changed + PAGE_SIZE_FALLBACK - 1) / PAGE_SIZE_FALLBACK,
                                   PAGE_SIZE_FALLBACK);
            json_string(json, "base_path", prev->path);
            /* A duplicate can have a different page map from its backing file. */
            if (prev->sample_hit != prev->hit)
                g_string_append_printf(json, ",\"previous_hit\":%llu", (unsigned long long)prev->sample_hit);
            append_ranges(json, "changed_ranges", (ByteRange *)spans->data, spans->len);
            if (opt_entropy) append_decimal(json, "entropy_delta", entropy - prev->entropy);
            if (delta) payload = changed;
        } else {
            g_string_append(json, ",\"baseline\":true");
        }
    }
    if (!delta) {
        g_array_set_size(spans, 0);
        ByteRange full = { 0, c->len };
        g_array_append_val(spans, full);
    }

    DumpKey key = { .hash = hash, .len = c->len, .sha256 = sha256 };
    StoredDump *found = stream->seen && !checkpoint ? g_hash_table_lookup(stream->seen, &key) : NULL;
    /* If both buffers are available, a known byte difference always wins
     * over a matching fingerprint. */
    if (found && comparable && found->hit == prev->hit && !same) found = NULL;
    if (found) {
        if (dedup_lru.tail != &found->lru) {
            g_queue_unlink(&dedup_lru, &found->lru);
            g_queue_push_tail_link(&dedup_lru, &found->lru);
        }
        STAT_ADD(ac->stats.duplicates, 1);
        g_string_append_printf(json, ",\"dumped_len\":0,\"stored_len\":0,\"stored\":false,"
                               "\"dedup_skipped\":true,\"dedup_hit\":%llu",
                               (unsigned long long)found->hit);
        json_string(json, "dedup_of", found->basename);
        stream->since_full++;
        remember_snapshot(job, found->basename, found->hit, hash, sha256, entropy);
        return;
    }

    if (ac->diff != DIFF_OFF) json_string(json, "snapshot_kind", delta ? "delta" : "full");
    if (ac->compress) json_string(json, "compression", "zstd");
    if (delta || ac->compress) {
        char *path = g_strconcat(job->filepath, delta ? ".delta" : "",
                                 ac->compress ? ".zst" : "", NULL);
        g_free(job->filepath);
        job->filepath = path;
    }
    size_t written = 0;
    int error = 0;
    unsigned attempts = 0;
    do {
        if (attempts) {
            STAT_ADD(ac->stats.write_retries, 1);
            if (retry_ms) g_usleep((gulong)retry_ms * 1000);
        }
        attempts++;
        if (write_snapshot(job, spans, force_sync, &written)) { error = 0; break; }
        error = errno;
    } while (attempts <= write_retries && error != EEXIST);

    if (attempts > 1 || error) g_string_append_printf(json, ",\"write_attempts\":%u", attempts);
    if (error) {
        STAT_ADD(ac->stats.write_errors, 1);
        g_string_append_printf(json, ",\"dumped_len\":0,\"stored_len\":0,\"stored\":false,"
                               "\"dump_error\":\"write_file_failed\",\"write_errno\":%d", error);
        json_string(json, "write_error", g_strerror(error));
        return;
    }
    STAT_ADD(ac->stats.stored, 1);
    STAT_ADD(ac->stats.bytes_stored, written);
    g_string_append_printf(json, ",\"dumped_len\":%zu,\"stored_len\":%zu,\"stored\":true",
                           payload, written);
    json_string(json, "dump_path", job->filepath);
    g_autofree char *basename = g_path_get_basename(job->filepath);
    if (report_fd >= 0) {
        bool embedded = embed_dump(basename, c->data, spans, payload);
        g_string_append_printf(json, ",\"report_embedded\":%s", embedded ? "true" : "false");
    }
    if (stream->seen) {
        if (checkpoint) g_hash_table_remove_all(stream->seen);
        index_dump(stream->seen, &key, basename, job->hit);
    }
    stream->since_full = delta ? stream->since_full + 1 : 1;
    remember_snapshot(job, basename, job->hit, hash, sha256, entropy);
}

static void finish_dump(WriteJob *job, bool force_sync)
{
    gint64 started = g_get_monotonic_time();
    if (job->capture.data) process_dump(job, force_sync);
    if (job->next) g_string_append(job->json, ",\"dumps\":{");
    for (WriteJob *item = job->next, *next; item; item = next) {
        next = item->next;
        if (item->capture.data) process_dump(item, force_sync);
        g_string_append_len(job->json, item->json->str, (gssize)item->json->len);
        g_string_append(job->json, next ? "}," : "}}");
        g_string_free(item->json, TRUE);
        release_capture(item->capture.shared, item->capture.data);
        g_free(item->capture.unreadable);
        g_free(item->filepath);
        g_free(item);
    }
    g_string_append_c(job->json, '}');
    log_json_line(job->json->str);
    STAT_ADD(job->ac->stats.processing_us, g_get_monotonic_time() - started);
    if (job->notify) notify_external_orchestrator(job->json->str);
    g_string_free(job->json, TRUE);
    release_capture(job->capture.shared, job->capture.data);
    g_free(job->capture.unreadable);
    g_free(job->filepath);
    g_free(job);
}

static guint flow_hash(gconstpointer ptr)
{
    const FlowKey *k = ptr;
    uint64_t x = k->cr3 ^ (k->pid * 31) ^ (k->thread * 65537);
    return (guint)(x ^ (x >> 32));
}

static gboolean flow_equal(gconstpointer lhs, gconstpointer rhs)
{
    const FlowKey *a = lhs, *b = rhs;
    return a->cr3 == b->cr3 && a->pid == b->pid && a->thread == b->thread;
}

static FlowKey thread_key(const GuestContext *ctx, unsigned vcpu)
{
    return (FlowKey){ ctx->cr3 & UINT64_C(0x7ffffffffffff000),
                      system_emulation ? ctx->pid : (uint64_t)host_pid,
                      ctx->tid ? ctx->tid : (UINT64_C(1) << 63) | vcpu };
}

static void refresh_active(AnchorConfig *ac)
{
    uint32_t bit = UINT32_C(1) << ac->id;
    bool armed = ac->source ? !ac->blocked && STAT_LOAD(ac->pending) : ac->enabled;
    if (armed && (!ac->max_count || STAT_LOAD(ac->stats.hits) < ac->max_count))
        __atomic_fetch_or(&active_anchors, bit, __ATOMIC_RELAXED);
    else
        __atomic_fetch_and(&active_anchors, ~bit, __ATOMIC_RELAXED);
}

static void discard_frames(AnchorConfig *ac)
{
    if (!ac || !ac->frames) return;
    g_hash_table_remove_all(ac->frames);
    __atomic_store_n(&ac->pending, 0, __ATOMIC_RELAXED);
    refresh_active(ac);
}

/* Links are embedded in the samples owned by last_values. */
static void reset_changes(AnchorConfig *ac)
{
    if (!ac->last_values) return;
    g_hash_table_remove_all(ac->last_values);
    g_queue_init(&ac->change_lru);
}

static bool value_changed(AnchorConfig *ac, GuestContext *ctx)
{
    if (!eval_expr(ac->onchange, ctx, &ctx->current)) {
        STAT_ADD(ac->stats.change_errors, 1);
        return false;
    }
    ChangeSample *sample = g_hash_table_lookup(ac->last_values, &ctx->key);
    if (!sample) {
        if (ac->change_lru.length == MAX_FLOW_KEYS) {
            GList *oldest = g_queue_pop_head_link(&ac->change_lru);
            ChangeSample *old = oldest->data;
            g_hash_table_remove(ac->last_values, &old->key);
        }
        sample = g_new0(ChangeSample, 1);
        sample->key = ctx->key;
        sample->link.data = sample;
        g_hash_table_insert(ac->last_values, &sample->key, sample);
        g_queue_push_tail_link(&ac->change_lru, &sample->link);
    } else {
        ctx->had_sample = true;
        ctx->before = sample->value;
        if (ac->change_lru.tail != &sample->link) {
            g_queue_unlink(&ac->change_lru, &sample->link);
            g_queue_push_tail_link(&ac->change_lru, &sample->link);
        }
    }
    sample->value = ctx->current;
    if (ctx->had_sample && ctx->before == ctx->current) {
        STAT_ADD(ac->stats.unchanged, 1);
        return false;
    }
    return true;
}

/* flow_mutex protects the per-thread LIFO and the first/change decision. */
static void arm_target(AnchorConfig *ac, GuestContext *ctx, uint64_t hit)
{
    AnchorConfig *target = ac->target;
    if (!target || target->blocked) return;
    if (target->max_count && STAT_LOAD(target->stats.hits) >= target->max_count) return;
    ctx->link_json = g_string_new(NULL);
    GPtrArray *stack = g_hash_table_lookup(target->frames, &ctx->key);
    if (STAT_LOAD(target->pending) >= MAX_PENDING_FRAMES) {
        STAT_ADD(ac->stats.link_overflow, 1);
        json_string(ctx->link_json, "link_error", "too_many_frames");
        /* Losing the top of a stack must never bind a return to a stale caller. */
        if (stack) {
            __atomic_fetch_sub(&target->pending, stack->len, __ATOMIC_RELAXED);
            g_hash_table_remove(target->frames, &ctx->key);
            refresh_active(target);
        }
        return;
    }
    if (!stack) {
        stack = g_ptr_array_new_with_free_func(g_free);
        g_hash_table_insert(target->frames, g_memdup2(&ctx->key, sizeof(ctx->key)), stack);
    }
    guint count = ac->saves ? ac->saves->len : 0;
    SavedFrame *frame = g_malloc0(sizeof(SavedFrame) + count * sizeof(uint64_t));
    frame->hit = hit;
    frame->generation = ac->generation;
    g_string_append_printf(ctx->link_json, ",\"armed_anchor\":%d,\"link_depth\":%u,\"saved\":{",
                           target->id, stack->len + 1);
    for (guint i = 0; i < count; i++) {
        const NamedValue *v = g_ptr_array_index(ac->saves, i);
        g_string_append_printf(ctx->link_json, "%s\"%s\":", i ? "," : "", v->name);
        if (eval_expr(v->expr, ctx, &frame->values[i])) {
            frame->valid |= UINT64_C(1) << i;
            g_string_append_printf(ctx->link_json, "\"0x%llx\"", (unsigned long long)frame->values[i]);
        } else {
            STAT_ADD(ac->stats.save_errors, 1);
            g_string_append(ctx->link_json, "null");
        }
    }
    g_string_append_c(ctx->link_json, '}');
    g_ptr_array_add(stack, frame);
    STAT_ADD(target->pending, 1);
    refresh_active(target);
}

/* The shared limit is authoritative even when each vCPU samples locally. */
static bool claim_hit(AnchorConfig *ac, uint64_t *hit)
{
    AnchorStats *stats = &ac->stats;
    if (ac->max_count) {
        uint64_t previous = STAT_LOAD(stats->hits);
        do {
            if (previous >= ac->max_count) return false;
            *hit = previous + 1;
        } while (!__atomic_compare_exchange_n(&stats->hits, &previous, *hit, true,
                                               __ATOMIC_RELAXED, __ATOMIC_RELAXED));
        if (*hit == ac->max_count) {
            uint32_t bit = UINT32_C(1) << ac->id;
            __atomic_fetch_and(&active_anchors, ~bit, __ATOMIC_RELAXED);
        }
    } else {
        *hit = __atomic_add_fetch(&stats->hits, 1, __ATOMIC_RELAXED);
    }
    return true;
}

static bool verify_pattern(AnchorConfig *ac, uint64_t pc);

static bool select_hit(AnchorConfig *ac, unsigned int vcpu, GuestContext *ctx, uint64_t *hit)
{
    AnchorStats *stats = &ac->stats;
    STAT_ADD(stats->candidates, 1);
    if (ac->after_sec > 0 && (double)(g_get_monotonic_time() - start_us) < ac->after_sec * 1e6) {
        STAT_ADD(stats->time_filtered, 1);
        STAT_ADD(stats->filtered, 1);
        return false;
    }
    if (ac->user_only && !is_user_mode(ctx->regs)) {
        STAT_ADD(stats->privilege_filtered, 1);
        STAT_ADD(stats->filtered, 1);
        return false;
    }
    if (ac->needs_context) {
        if (ac->checks_modules) resolve_guest_context(ctx);
        else identify_guest(ctx);
        uint64_t *reason = NULL;
        if (ac->module && g_strcmp0(ac->module, ctx->module_folded)) reason = &stats->module_filtered;
        else if (ac->process && g_strcmp0(ac->process, ctx->process_folded)) reason = &stats->process_filtered;
        else if (ac->use_rva && ctx->rva != ac->target_rva) reason = &stats->rva_filtered;
        else if (ac->pid && ctx->pid != ac->pid) reason = &stats->pid_filtered;
        else if (ac->tid && ctx->tid != ac->tid) reason = &stats->tid_filtered;
        if (reason) {
            STAT_ADD(*reason, 1);
            STAT_ADD(stats->filtered, 1);
            return false;
        }
    }
    /* A fixed address can refer to a different build or remapped code.
     * Reject before consuming a return frame or advancing any sampling. */
    if (ac->expect && !verify_pattern(ac, ctx->rip)) {
        STAT_ADD(stats->filtered, 1);
        return false;
    }
    if (ac->source || ac->target || ac->onchange) ctx->key = thread_key(ctx, vcpu);
    if (ac->source) {
        GPtrArray *stack = g_hash_table_lookup(ac->frames, &ctx->key);
        if (!stack || !stack->len) {
            STAT_ADD(stats->no_frame, 1);
            return false;
        }
        /* Each matching return consumes one frame, including a return
         * hidden by cond/onchange/every. Otherwise an inner call's saved
         * arguments would leak into the outer call. */
        ctx->input = g_ptr_array_steal_index(stack, stack->len - 1);
        if (!stack->len) g_hash_table_remove(ac->frames, &ctx->key);
        __atomic_fetch_sub(&ac->pending, 1, __ATOMIC_RELAXED);
        refresh_active(ac);
    }
    if (ac->condition) {
        uint64_t matched;
        if (!eval_expr(ac->condition, ctx, &matched)) {
            STAT_ADD(stats->cond_eval_errors, 1);
            return false;
        }
        if (!matched) {
            STAT_ADD(stats->cond_rejected, 1);
            return false;
        }
    }
    if (ac->onchange && !value_changed(ac, ctx)) return false;
    uint64_t attempt = __atomic_fetch_add(&stats->eligible, 1, __ATOMIC_RELAXED);
    if (ac->every_n > 1) {
        if (ac->vcpu_attempt) {
            VcpuAttempts *cpu = qemu_plugin_scoreboard_find(ac->vcpu_attempt, vcpu);
            if (cpu->generation != ac->generation)
                *cpu = (VcpuAttempts){ .generation = ac->generation };
            attempt = cpu->count++;
        }
        if (attempt % ac->every_n) {
            STAT_ADD(stats->sampled_out, 1);
            return false;
        }
    }
    return claim_hit(ac, hit);
}

static void append_registers(GString *json, const AnchorConfig *ac, const GuestContext *ctx)
{
    uint64_t rip = ctx->rip;
    if (!ac->dump_regs || !g_atomic_int_get(&regs_initialized)) return;
    g_string_append(json, ",\"regs\":{\"rip\":");
    json_hex_u64(json, rip);
    if (ac->selected_regs) {
        for (size_t i = 0; ac->selected_regs[i]; i++) {
            const char *name = ac->selected_regs[i];
            uint64_t val;
            if (!strcmp(name, "rip")) continue;
            if (!strcmp(name, "ip")) val = rip & UINT16_MAX;
            else if (!strcmp(name, "eip")) val = rip & UINT32_MAX;
            else if (!read_reg(ac->selected_entries[i], ctx->regs, &val)) {
                g_string_append_printf(json, ",\"%s\":null", name);
                continue;
            }
            g_string_append(json, ",\"");
            g_string_append(json, name);
            g_string_append(json, "\":");
            json_hex_u64(json, val);
        }
    } else {
        for (guint i = 0; i < dump_reg_list->len; i++) {
            RegEntry *re = g_ptr_array_index(dump_reg_list, i);
            uint64_t val;
            if (!read_reg(re, ctx->regs, &val)) continue;
            g_string_append(json, re->json_field);
            json_hex_u64(json, val);
        }
    }
    g_string_append_c(json, '}');
}

static void append_stack(GString *json, uint64_t rsp, size_t len)
{
    g_string_append_printf(json, ",\"stack\":{\"va\":\"0x%llx\",\"req_len\":%zu,\"hex\":\"",
                           (unsigned long long)rsp, len);
    size_t done = 0;
    while (done < len && guest_range_valid(rsp, done + 1)) {
        uint64_t va = rsp + done;
        size_t left = PAGE_SIZE_FALLBACK - (va & (PAGE_SIZE_FALLBACK - 1));
        size_t n = MIN(left, len - done);
        GByteArray *buf = get_scratch_buffer();
        if (!qemu_plugin_read_memory_vaddr(va, buf, n) || buf->len < n) break;
        append_hex_bytes(json, buf->data, n);
        done += n;
    }
    g_string_append_printf(json, "\",\"read_len\":%zu}", done);
}

static void append_context(GString *json, const AnchorConfig *ac, const GuestContext *ctx)
{
    if (ctx->module) {
        json_string(json, "module", ctx->module);
        g_string_append_printf(json, ",\"module_base\":\"0x%llx\",\"rva\":\"0x%llx\","
                               "\"module_size\":%u,\"module_source\":\"peb_walk\",\"peb_walks\":%llu",
                               (unsigned long long)ctx->base, (unsigned long long)ctx->rva,
                               ctx->module_size, (unsigned long long)ctx->walks);
    }
    if (ctx->process) json_string(json, "process", ctx->process);
    if (ctx->image_base) g_string_append_printf(json, ",\"process_base\":\"0x%llx\"",
                                                (unsigned long long)ctx->image_base);
    if (ctx->pid) g_string_append_printf(json, ",\"pid\":%llu", (unsigned long long)ctx->pid);
    if (ctx->tid) g_string_append_printf(json, ",\"tid\":%llu", (unsigned long long)ctx->tid);
    if (ac && ac->values) {
        g_string_append(json, ",\"values\":{");
        for (guint i = 0; i < ac->values->len; i++) {
            NamedValue *v = g_ptr_array_index(ac->values, i);
            uint64_t value;
            g_string_append_printf(json, "%s\"%s\":", i ? "," : "", v->name);
            if (eval_expr(v->expr, ctx, &value))
                g_string_append_printf(json, "\"0x%llx\"", (unsigned long long)value);
            else g_string_append(json, "null");
        }
        g_string_append_c(json, '}');
    }
}

static void free_range(gpointer ptr)
{
    WatchRange *r = ptr;
    g_free(r->shadow);
    g_free(r->unknown);
    g_free(r);
}

/* Range bounds are a cheap rejection filter. Recheck the exact range
 * under the anchor's lock before accessing any mutable state. */
static void update_watch_bounds(AnchorConfig *ac)
{
    uint64_t first = UINT64_MAX, last = 0, pages = 0;
    for (guint i = 0; i < ac->ranges->len; i++) {
        const WatchRange *r = g_ptr_array_index(ac->ranges, i);
        first = MIN(first, r->first);
        last = MAX(last, r->last);
        /* A folded page number can admit extra candidates, never exclude
         * a real match. A large range needs no per-page iteration. */
        uint64_t start = r->first / PAGE_SIZE_FALLBACK;
        uint64_t span = r->last / PAGE_SIZE_FALLBACK - start;
        if (span >= 63) pages = UINT64_MAX;
        else {
            uint64_t bits = UINT64_MAX >> (63 - span);
            pages |= (start & 63) ? rotl64(bits, start & 63) : bits;
        }
    }
    /* Publish a combined interval so unrelated accesses need no QEMU
     * helpers and no per-anchor scan. Only range updates take this lock. */
    g_mutex_lock(&watch_index_mutex);
    __atomic_store_n(&ac->watch_min, first, __ATOMIC_RELAXED);
    __atomic_store_n(&ac->watch_max, last, __ATOMIC_RELAXED);
    __atomic_store_n(&ac->watching, ac->ranges->len, __ATOMIC_RELAXED);
    uint32_t bit = UINT32_C(1) << ac->id;
    for (uint64_t changed = ac->watch_pages ^ pages; changed; changed &= changed - 1) {
        uint32_t *bucket = &watch_by_page[__builtin_ctzll(changed)];
        __atomic_store_n(bucket, STAT_LOAD(*bucket) ^ bit, __ATOMIC_RELAXED);
    }
    ac->watch_pages = pages;
    uint32_t mask = STAT_LOAD(armed_watches) & ~bit;
    for (uint32_t rest = mask; rest; rest &= rest - 1) {
        const AnchorConfig *other = &anchors[__builtin_ctz(rest)];
        uint64_t low = STAT_LOAD(other->watch_min), high = STAT_LOAD(other->watch_max);
        first = MIN(first, low);
        last = MAX(last, high);
    }
    /* QEMU supplies at most 16 bytes per value. Include accesses starting
     * just before a range, without wrapping at address zero. */
    __atomic_store_n(&watched_min, first >= 15 ? first - 15 : 0, __ATOMIC_RELAXED);
    __atomic_store_n(&watched_max, last, __ATOMIC_RELAXED);
    if (ac->ranges->len) mask |= bit;
    __atomic_store_n(&armed_watches, mask, __ATOMIC_RELEASE);
    g_mutex_unlock(&watch_index_mutex);
}

static void disarm_watches(AnchorConfig *ac)
{
    if (!ac->ranges) return;
    g_ptr_array_set_size(ac->ranges, 0);
    update_watch_bounds(ac);
}

/* A recycled linux-user vCPU index denotes a new guest thread. Drop the
 * fallback key without disturbing TEB-based keys on migrated Windows threads. */
static void forget_vcpu_key(AnchorConfig *ac, unsigned vcpu)
{
    uint64_t thread = (UINT64_C(1) << 63) | vcpu;
    GHashTable *tables[] = { ac->last_values, ac->frames };
    for (size_t t = 0; t < G_N_ELEMENTS(tables); t++) {
        if (!tables[t]) continue;
        GHashTableIter it;
        gpointer key, value;
        g_hash_table_iter_init(&it, tables[t]);
        while (g_hash_table_iter_next(&it, &key, &value)) {
            if (((FlowKey *)key)->thread != thread) continue;
            if (tables[t] == ac->frames) {
                GPtrArray *frames = value;
                __atomic_fetch_sub(&ac->pending, frames->len, __ATOMIC_RELAXED);
            } else {
                ChangeSample *sample = value;
                g_queue_unlink(&ac->change_lru, &sample->link);
            }
            g_hash_table_iter_remove(&it);
        }
    }
    if (ac->source) refresh_active(ac);
    if (!ac->watch_thread) return;
    g_mutex_lock(&ac->watch_mutex);
    for (guint i = ac->ranges->len; i > 0; i--) {
        WatchRange *r = g_ptr_array_index(ac->ranges, i - 1);
        if (r->key.thread == thread) g_ptr_array_remove_index_fast(ac->ranges, i - 1);
    }
    update_watch_bounds(ac);
    g_mutex_unlock(&ac->watch_mutex);
}

/* No allocator calls in the atfork hook. The first child callback owns
 * this cleanup before any of the child's vCPUs can use inherited state. */
static void reset_child_state(void)
{
    g_mutex_lock(&flow_mutex);
    if (g_atomic_int_get(&child_needs_reset)) {
        if (crypto_seen) {
            g_hash_table_remove_all(crypto_seen);
            crypto_matches = crypto_site_overflow = 0;
        }
        for (int i = 0; i < num_anchors; i++) {
            AnchorConfig *ac = &anchors[i];
            discard_frames(ac);
            reset_changes(ac);
            disarm_watches(ac);
        }
        for (guint i = 0; trace_rings && i < trace_rings->len; i++) {
            TraceRing *ring = g_ptr_array_index(trace_rings, i);
            for (int j = 0; j < num_anchors; j++)
                g_queue_clear_full(&ring->requests[j], free_trace_request);
            ring->pending = 0;
            close_trace(ring, NULL);
        }
        g_atomic_int_set(&child_needs_reset, 0);
    }
    g_mutex_unlock(&flow_mutex);
}

static void vcpu_exit_cb(unsigned vcpu, void *unused)
{
    (void)unused;
    if (crypto_slots && crypto_batches) crypto_drain(vcpu, NULL);
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    if (control_fd >= 0) g_rw_lock_reader_lock(&control_gate);
    if (trace_slots) {
        TraceSlot *slot = qemu_plugin_scoreboard_find(trace_slots, vcpu);
        if (slot->ring) {
            close_trace(slot->ring, "vcpu_exit");
            g_mutex_lock(&trace_mutex);
            g_ptr_array_remove_fast(trace_rings, slot->ring);
            *slot = (TraceSlot){ 0 };
            g_mutex_unlock(&trace_mutex);
        }
    }
    if (thread_state) {
        g_mutex_lock(&flow_mutex);
        for (int i = 0; i < num_anchors; i++) {
            AnchorConfig *ac = &anchors[i];
            forget_vcpu_key(ac, vcpu);
            if (ac->vcpu_attempt) {
                VcpuAttempts *cpu = qemu_plugin_scoreboard_find(ac->vcpu_attempt, vcpu);
                if (ac->simple_stride) STAT_ADD(ac->stats.eligible, cpu->visits);
                *cpu = (VcpuAttempts){ 0 };
            }
        }
        g_mutex_unlock(&flow_mutex);
    }
    if (control_fd >= 0) g_rw_lock_reader_unlock(&control_gate);
}

static FlowKey watch_key(const AnchorConfig *ac, const GuestContext *ctx, unsigned vcpu)
{
    FlowKey key = thread_key(ctx, vcpu);
    if (!ac->watch_thread) key.thread = 0;
    return key;
}

/* A hole anywhere in the requested interval must not invalidate readable
 * bytes elsewhere. Unknown bytes become known on their first observed access. */
static void read_watch_shadow(WatchRange *range, size_t len)
{
    Capture c = { 0 };
    bool any = capture_guest_memory(range->first, len, HOLES_ZERO, &c, NULL, false);
    range->shadow = c.data ? c.data : g_try_malloc(len);
    if (range->shadow && (!any || c.unreadable)) {
        range->unknown = g_try_malloc((len + 7) / 8);
        if (!range->unknown) {
            g_clear_pointer(&range->shadow, g_free);
        } else if (!any) {
            memset(range->unknown, 0xff, (len + 7) / 8);
        } else {
            memset(range->unknown, 0, (len + 7) / 8);
            for (size_t pos = 0; pos < len; ) {
                size_t page = (pos + c.first_offset) / PAGE_SIZE_FALLBACK;
                size_t end = MIN(len, (page + 1) * PAGE_SIZE_FALLBACK - c.first_offset);
                if (c.unreadable[page / 8] & (1U << (page % 8))) {
                    size_t i = pos;
                    while (i < end && (i & 7)) {
                        range->unknown[i / 8] |= (uint8_t)(1U << (i % 8));
                        i++;
                    }
                    size_t bytes = (end - i) / 8;
                    memset(range->unknown + i / 8, 0xff, bytes);
                    for (i += bytes * 8; i < end; i++)
                        range->unknown[i / 8] |= (uint8_t)(1U << (i % 8));
                }
                pos = end;
            }
        }
    }
    g_free(c.unreadable);
}

static void arm_watch(AnchorConfig *ac, const GuestContext *ctx, unsigned vcpu,
                      uint64_t hit, GString *json)
{
    uint64_t va = 0, len = 0;
    bool valid = eval_expr(ac->watch, ctx, &va) && eval_expr(ac->watchlen, ctx, &len) &&
                 guest_range_valid(va, len);
    FlowKey key = watch_key(ac, ctx, vcpu);
    g_mutex_lock(&ac->watch_mutex);
    for (guint i = 0; i < ac->ranges->len; i++) {
        WatchRange *r = g_ptr_array_index(ac->ranges, i);
        if (!flow_equal(&r->key, &key)) continue;
        g_ptr_array_remove_index_fast(ac->ranges, i);
        break;
    }
    if (!valid) {
        update_watch_bounds(ac);
        g_mutex_unlock(&ac->watch_mutex);
        STAT_ADD(ac->stats.watch_errors, 1);
        json_string(json, "watch_error", "invalid_range");
        return;
    }
    if (ac->ranges->len >= MAX_WATCH_RANGES) {
        g_mutex_unlock(&ac->watch_mutex);
        STAT_ADD(ac->stats.watch_errors, 1);
        json_string(json, "watch_error", "too_many_ranges");
        return;
    }
    WatchRange *r = g_new0(WatchRange, 1);
    *r = (WatchRange){ .key = key, .first = va, .last = va + (len - 1), .hit = hit };
    /* The old value is the last one observed, never inferred from a
     * post-store read. Missing or large ranges still get all new values. */
    if (len <= ac->watch_shadow && (ac->watchmode & QEMU_PLUGIN_MEM_W))
        read_watch_shadow(r, (size_t)len);
    g_string_append_printf(json, ",\"watch_shadow\":%s", r->shadow ? "true" : "false");
    g_ptr_array_add(ac->ranges, r);
    update_watch_bounds(ac);
    g_mutex_unlock(&ac->watch_mutex);
    g_string_append_printf(json, ",\"watch_va\":\"0x%llx\",\"watch_len\":%llu",
                           (unsigned long long)va, (unsigned long long)len);
    json_string(json, "watch_mode", ac->watchmode == QEMU_PLUGIN_MEM_R ? "read" :
                ac->watchmode == QEMU_PLUGIN_MEM_W ? "write" : "rw");
}

static void append_hex(GString *json, const char *key, const uint8_t *bytes, size_t size)
{
    json_string_start(json, key);
    append_hex_bytes(json, bytes, size);
    g_string_append_c(json, '"');
}

static bool memory_bytes(qemu_plugin_meminfo_t info, uint8_t bytes[16], unsigned size)
{
    qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
    uint64_t low, high = 0;
    switch (value.type) {
    case QEMU_PLUGIN_MEM_VALUE_U8: low = value.data.u8; break;
    case QEMU_PLUGIN_MEM_VALUE_U16: low = value.data.u16; break;
    case QEMU_PLUGIN_MEM_VALUE_U32: low = value.data.u32; break;
    case QEMU_PLUGIN_MEM_VALUE_U64: low = value.data.u64; break;
    case QEMU_PLUGIN_MEM_VALUE_U128: low = value.data.u128.low; high = value.data.u128.high; break;
    default: return false;
    }
    bool be = qemu_plugin_mem_is_big_endian(info);
    for (unsigned i = 0; i < size; i++) {
        uint64_t word = i < 8 ? low : high;
        bytes[be ? size - i - 1 : i] = (uint8_t)(word >> (8 * (i % 8)));
    }
    return true;
}

static void observe_range(AnchorConfig *ac, const GuestContext *ctx, unsigned vcpu, uint64_t addr,
                          uint64_t end, unsigned size, bool store, const uint8_t *bytes)
{
    FlowKey key = watch_key(ac, ctx, vcpu);
    g_mutex_lock(&ac->watch_mutex);
    for (guint i = 0; i < ac->ranges->len; i++) {
        WatchRange *r = g_ptr_array_index(ac->ranges, i);
        if (end < r->first || addr > r->last || !flow_equal(&key, &r->key)) continue;
        uint64_t first = MAX(addr, r->first);
        size_t count = (size_t)(MIN(end, r->last) - first + 1);
        uint64_t off = first - r->first;
        const uint8_t *data = bytes + (first - addr);
        GString *json = g_string_sized_new(512);
        g_string_append_printf(json, "{\"event\":\"memory_access\",\"schema_version\":2,"
                "\"ts\":%lld,\"anchor\":%d,\"hit\":%llu,\"generation\":%llu,\"vcpu\":%u,"
                "\"watch_event\":%llu,\"access\":\"%s\",\"rip\":\"0x%llx\",\"cr3\":\"0x%llx\","
                "\"watch_va\":\"0x%llx\",\"access_va\":\"0x%llx\",\"access_size\":%u,"
                "\"offset\":%llu,\"size\":%zu", (long long)g_get_real_time(), ac->id,
                (unsigned long long)r->hit, (unsigned long long)ac->generation, vcpu,
                (unsigned long long)++r->events, store ? "write" : "read",
                (unsigned long long)ctx->rip, (unsigned long long)ctx->cr3,
                (unsigned long long)r->first, (unsigned long long)addr, size,
                (unsigned long long)off, count);
        if (!system_emulation) g_string_append_printf(json, ",\"host_pid\":%d", (int)host_pid);
        if (ac->name) json_string(json, "name", ac->name);
        append_context(json, NULL, ctx);
        if (r->shadow) {
            bool known = true;
            if (r->unknown) {
                for (uint64_t j = off; j < off + count; j++) {
                    uint8_t bit = (uint8_t)(1U << (j % 8));
                    if (r->unknown[j / 8] & bit) known = false;
                    r->unknown[j / 8] &= (uint8_t)~bit;
                }
            }
            if (store && known) append_hex(json, "previous_hex", r->shadow + off, count);
            memcpy(r->shadow + off, data, count);
        }
        append_hex(json, "value_hex", data, count);
        g_string_append_c(json, '}');
        STAT_ADD(ac->stats.watch_events, 1);
        if (ac->watch_count && r->events >= ac->watch_count) {
            g_ptr_array_remove_index_fast(ac->ranges, i);
            update_watch_bounds(ac);
        }
        log_json_line(json->str);
        g_string_free(json, TRUE);
        break;
    }
    g_mutex_unlock(&ac->watch_mutex);
}

static void memory_access(unsigned vcpu, qemu_plugin_meminfo_t info, uint64_t addr, void *pc)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    uint32_t mask = __atomic_load_n(&armed_watches, __ATOMIC_ACQUIRE);
    if (!mask || addr > STAT_LOAD(watched_max) || addr < STAT_LOAD(watched_min)) return;
    unsigned page = (addr / PAGE_SIZE_FALLBACK) & 63;
    uint32_t possible = STAT_LOAD(watch_by_page[page]);
    if (G_UNLIKELY(addr % PAGE_SIZE_FALLBACK > PAGE_SIZE_FALLBACK - 16))
        possible |= STAT_LOAD(watch_by_page[(page + 1) & 63]);
    mask &= possible;
    if (!mask) return;
    unsigned shift = qemu_plugin_mem_size_shift(info);
    if (shift > 4) return;
    unsigned size = 1U << shift;
    uint64_t end = addr > UINT64_MAX - (size - 1) ? UINT64_MAX : addr + (size - 1);
    bool store = qemu_plugin_mem_is_store(info);
    unsigned type = store ? QEMU_PLUGIN_MEM_W : QEMU_PLUGIN_MEM_R;
    RegisterCache regs;
    regs.valid = 0;
    g_auto(GuestContext) ctx = { .regs = &regs, .rip = (uintptr_t)pc };
    bool resolved = false;
    uint8_t bytes[16] = { 0 };
    while (mask) {
        unsigned id = (unsigned)__builtin_ctz(mask);
        mask &= mask - 1;
        AnchorConfig *ac = &anchors[id];
        if (!(ac->watchmode & type) || addr > STAT_LOAD(ac->watch_max) ||
            end < STAT_LOAD(ac->watch_min)) continue;
        if (!resolved) {
            if (!memory_bytes(info, bytes, size)) return;
            if (system_emulation || peb_cfg.enabled) resolve_guest_context(&ctx);
            resolved = true;
        }
        if (ac->user_only && !is_user_mode(&regs)) continue;
        if (control_fd >= 0) g_rw_lock_reader_lock(&control_gate);
        observe_range(ac, &ctx, vcpu, addr, end, size, store, bytes);
        if (control_fd >= 0) g_rw_lock_reader_unlock(&control_gate);
    }
}

static WriteJob *capture_stream(AnchorConfig *ac, DumpStream *stream, const GuestContext *ctx,
                                GString *json, unsigned int vcpu, uint64_t hit, gint64 ts,
                                WriteJob *earlier)
{
    WriteJob job = { .ac = ac, .cr3 = ctx->cr3, .hit = hit, .stream = stream, .pe = stream->pe,
                     .notify = ac->pause_on_hit, .json = json };
    const char *error = NULL;
    uint64_t len = 0;
    if (!stream->address) {
        WriteJob *empty = g_new(WriteJob, 1);
        *empty = job;
        return empty;
    }
    if (!eval_expr(stream->address, ctx, &job.va)) {
        error = "failed_eval_dumpva";
    } else {
        g_string_append_printf(json, ",\"dump_va\":\"0x%llx\"", (unsigned long long)job.va);
        if (job.pe) {
            uint32_t size;
            if (inspect_pe_header(job.va, &size, &job.magic, &job.machine,
                                  &job.sections, &job.subsystem)) len = size;
            else error = "invalid_pe_header";
        } else if (!eval_expr(stream->length, ctx, &len)) {
            error = "failed_eval_dumplen";
        } else if (!len || len > MAX_PE_IMAGE_SIZE) {
            error = "invalid_dumplen";
        }
    }
    if (!error) {
        g_string_append_printf(json, ",\"req_len\":%llu", (unsigned long long)len);
        job.req_len = (size_t)len;
        if (!share_sibling(&job, earlier) && !capture_payload(&job)) error = "read_memory_failed";
    }
    if (ac->page_map || job.capture.unreadable) append_page_map(json, &job.capture);
    if (error) {
        STAT_ADD(ac->stats.read_errors, 1);
        json_string(json, "dump_error", error);
        g_string_append(json, ",\"captured_len\":0,\"read_len\":0,\"dumped_len\":0,"
                              "\"stored_len\":0,\"stored\":false");
    } else {
        STAT_ADD(ac->stats.bytes_read, job.capture.read_len);
        if (job.capture.read_len < len) STAT_ADD(ac->stats.partial_reads, 1);
        char suffix[32] = "";
        if (fork_child) g_snprintf(suffix, sizeof(suffix), "-p%d", (int)host_pid);
        job.filepath = g_strdup_printf("%s/anchor%d-%04llu-vcpu%u-0x%llx-%lld%s%s%s.bin",
                dump_dir ? dump_dir : ".", ac->id, (unsigned long long)hit,
                vcpu, (unsigned long long)job.va, (long long)ts, suffix,
                stream->name ? "-" : "", stream->name ? stream->name : "");
        job.total_bytes = job.capture.len;
    }
    WriteJob *result = g_new(WriteJob, 1);
    *result = job;
    return result;
}

static WriteJob *prepare_dump(AnchorConfig *ac, const GuestContext *ctx, GString *json,
                              unsigned int vcpu, uint64_t hit, gint64 ts)
{
    WriteJob *root = capture_stream(ac, &ac->primary, ctx, json, vcpu, hit, ts, NULL);
    WriteJob *tail = root;
    for (guint i = 0; ac->dumps && i < ac->dumps->len; i++) {
        DumpStream *d = g_ptr_array_index(ac->dumps, i);
        GString *part = g_string_new(NULL);
        g_string_append_printf(part, "\"%s\":{\"name\":\"%s\"", d->name, d->name);
        tail->next = capture_stream(ac, d, ctx, part, vcpu, hit, ts, root);
        tail = tail->next;
        root->total_bytes += tail->total_bytes;
    }
    return root;
}

static void unlink_control_socket(void);

static bool match_masked(const uint8_t buf[], const uint8_t sig[], const uint8_t mask[], size_t len);

/* Read the full range in the executing address space. Both a signature
 * crossing a TB and an explicit VA/RVA guard can extend past a branch. */
static bool verify_pattern(AnchorConfig *ac, uint64_t pc)
{
    if (ac->expect) STAT_ADD(ac->stats.expect_checks, 1);
    else STAT_ADD(ac->stats.boundary_checks, 1);
    GByteArray *buf = get_scratch_buffer();
    if (!guest_range_valid(pc, ac->sig_len) ||
        !qemu_plugin_read_memory_vaddr(pc, buf, ac->sig_len) || buf->len < ac->sig_len) {
        if (ac->expect) STAT_ADD(ac->stats.expect_unreadable, 1);
        else STAT_ADD(ac->stats.boundary_unreadable, 1);
        return false;
    }
    if (!match_masked(buf->data, ac->sig, ac->mask, ac->sig_len)) {
        if (ac->expect) STAT_ADD(ac->stats.expect_mismatch, 1);
        else STAT_ADD(ac->stats.boundary_mismatch, 1);
        return false;
    }
    return true;
}

static void execute_anchor(AnchorConfig *ac, const CallsiteData *cs, unsigned vcpu, GuestContext *ctx)
{
    uint64_t hit;
    bool flow = ac->source || ac->target || ac->onchange;
    if (flow) g_mutex_lock(&flow_mutex);
    bool accepted = ac->simple_stride ? claim_hit(ac, &hit) : select_hit(ac, vcpu, ctx, &hit);
    if (accepted && ac->source && hit == ac->max_count) discard_frames(ac);
    if (accepted && ac->target) {
        resolve_guest_context(ctx); /* saved expressions may reference the module */
        arm_target(ac, ctx, hit);
    }
    if (flow) g_mutex_unlock(&flow_mutex);
    if (!accepted) return;
    gint64 ts = g_get_real_time();
    if (!ctx->resolved) resolve_guest_context(ctx);
    uint64_t rsp = 0;
    read_reg(reg_rsp, ctx->regs, &rsp);
    g_autoptr(GString) json = g_string_sized_new(ac->dump_regs ? 1024 : 384);
    g_string_append_printf(json,
        "{\"ts\":%lld,\"event\":\"anchor_hit\",\"schema_version\":2,\"anchor\":%u,"
        "\"hit\":%llu,\"vcpu\":%u,\"rip\":\"0x%llx\",\"tb_vaddr\":\"0x%llx\","
        "\"rsp\":\"0x%llx\",\"cr3\":\"0x%llx\"",
        (long long)ts, ac->id, (unsigned long long)hit, vcpu,
        (unsigned long long)ctx->rip, (unsigned long long)cs->tb_vaddr,
        (unsigned long long)rsp, (unsigned long long)ctx->cr3);
    if (ac->name) json_string(json, "name", ac->name);
    if (!system_emulation) g_string_append_printf(json, ",\"host_pid\":%d", (int)host_pid);
    if (control_path) g_string_append_printf(json, ",\"generation\":%llu",
                                             (unsigned long long)ac->generation);
    if (cs->disas) json_string(json, "disas", cs->disas);
    if (crypto_enabled && cs->size) append_hex(json, "insn_hex", cs->bytes, cs->size);
    if (cs->symbol) json_string(json, "symbol", cs->symbol);
    if (ctx->link_json) g_string_append(json, ctx->link_json->str);
    if (ctx->input) {
        g_string_append_printf(json, ",\"linked_anchor\":%d,\"linked_hit\":%llu,\"linked_generation\":%llu",
                               ac->source->id, (unsigned long long)ctx->input->hit,
                               (unsigned long long)ctx->input->generation);
    }
    if (ac->onchange) {
        g_string_append_printf(json, ",\"onchange\":\"0x%llx\"", (unsigned long long)ctx->current);
        if (ctx->had_sample)
            g_string_append_printf(json, ",\"previous_value\":\"0x%llx\"", (unsigned long long)ctx->before);
    }
    append_context(json, ac, ctx);
    if (ac->watch) arm_watch(ac, ctx, vcpu, hit, json);
    if (ac->pause_on_hit) g_string_append(json, ",\"pause_requested\":true");
    append_registers(json, ac, ctx);
    if (ac->stack_bytes) append_stack(json, rsp, ac->stack_bytes);
    if (ac->callstack) append_callstack(json, ctx, rsp, ac->callstack);
    if (ac->history || ac->history_after) capture_history(json, ac, ctx, vcpu, hit);

    WriteJob *job = (ac->dumpva || ac->dumps) ? prepare_dump(ac, ctx, json, vcpu, hit, ts) : NULL;
    bool sync = ac->pause_on_hit || ac->exit_on_hit;
    if (job) {
        job->json = g_steal_pointer(&json);
        submit_dump_write(job, sync || opt_fsync_every);
    } else {
        if (sync) flush_writer_queue();
        g_string_append_c(json, '}');
        log_json_line(json->str);
        if (ac->pause_on_hit) notify_external_orchestrator(json->str);
    }
    if (ac->exit_on_hit) {
        if (trace_slots) close_trace(get_ring(vcpu), "exit_on_hit");
        g_mutex_lock(&log_mutex);
        if (log_fd >= 0) fsync(log_fd);
        if (report_fd >= 0) fsync(report_fd);
        g_mutex_unlock(&log_mutex);
        unlink_control_socket();
        _exit(0);
    }
}

/* For an unfiltered stride every verified visit is eligible. Unlimited
 * per-vCPU sites count in TCG. Finite sites check the global limit before
 * counting, even on TBs cached before another vCPU exhausted the anchor. */
static bool stride_due(AnchorConfig *ac, unsigned vcpu, bool counted_inline)
{
    if (!ac->vcpu_attempt) {
        if (__atomic_fetch_add(&ac->stats.eligible, 1, __ATOMIC_RELAXED) % ac->every_n)
            return false;
    } else {
        VcpuAttempts *cpu = qemu_plugin_scoreboard_find(ac->vcpu_attempt, vcpu);
        if (!counted_inline) {
            cpu->visits++;
            cpu->count++;
        }
        if (cpu->count != 1) return false;
        /* Unsigned wrap brings it back to 1 after exactly N visits. */
        cpu->count = 1 - ac->every_n;
    }
    /* A selected visit can lose a race to claim the last hit. Account for
     * selections separately so a lost race is not reported as a skip. */
    if (ac->max_count) STAT_ADD(ac->stride_selected, 1);
    return true;
}

/* Each instruction owns one callback, in configuration order. Register
 * values and the loader snapshot are shared only for this execution. Flow
 * state, predicates, sample counters and dump ownership stay per anchor. */
static void on_anchor_exec(unsigned vcpu, void *udata)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    const CallsiteData *cs = udata;
    uint32_t mask = cs->matches;
    bool single = !(mask & (mask - 1));
    if (!(STAT_LOAD(active_anchors) & mask)) goto inactive;
    if (single) {
        AnchorConfig *ac = &anchors[__builtin_ctz(mask)];
        if (ac->simple_stride) {
            if (cs->verify && !verify_pattern(ac, cs->insn_vaddr)) return;
            if (!stride_due(ac, vcpu, !cs->verify && !ac->max_count)) return;
        }
    }
    if (control_fd >= 0) g_rw_lock_reader_lock(&control_gate);
    RegisterCache regs;
    regs.valid = 0;
    GuestContext ctx = { .regs = &regs, .rip = cs->insn_vaddr };
    do {
        unsigned id = (unsigned)__builtin_ctz(mask);
        uint32_t bit = UINT32_C(1) << id;
        mask &= mask - 1;
        /* A previous anchor on this very instruction can arm a later one. */
        if (!(STAT_LOAD(active_anchors) & bit)) continue;
        AnchorConfig *ac = &anchors[id];
        bool boundary = cs->verify & bit;
        if (!single && ac->simple_stride) {
            if (boundary && !verify_pattern(ac, ctx.rip)) continue;
            if (!stride_due(ac, vcpu, false)) continue;
        }
        if (ac->diff != DIFF_OFF) g_mutex_lock(&ac->diff_mutex);
        if (STAT_LOAD(active_anchors) & bit) {
            gint64 start = g_get_monotonic_time();
            if (ac->simple_stride || !boundary || verify_pattern(ac, ctx.rip))
                execute_anchor(ac, cs, vcpu, &ctx);
            gint64 elapsed = g_get_monotonic_time() - start;
            if (elapsed) STAT_ADD(ac->stats.exec_us, elapsed);
        }
        if (ac->diff != DIFF_OFF) g_mutex_unlock(&ac->diff_mutex);
        if (mask && ac->pause_on_hit) {
            clear_guest_context(&ctx);
            regs.valid = 0;
            ctx = (GuestContext){ .regs = &regs, .rip = cs->insn_vaddr };
        } else if (mask && (ac->source || ac->target || ac->onchange)) {
            clear_hit_state(&ctx);
        }
    } while (mask);
    clear_guest_context(&ctx);
    if (control_fd >= 0) g_rw_lock_reader_unlock(&control_gate);
    if (STAT_LOAD(active_anchors) & cs->matches) return;
inactive:
    /* Only the owning vCPU writes its slot. Other vCPUs retire this same
     * cached callback when they next see the global limit was reached. */
    if (single) {
        AnchorConfig *ac = &anchors[__builtin_ctz(cs->matches)];
        if (ac->exhausted) qemu_plugin_u64_set(qemu_plugin_scoreboard_u64(ac->exhausted), vcpu, 1);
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
    while (len >= sizeof(uint64_t)) {
        uint64_t word, pattern, bits;
        memcpy(&word, buf, sizeof(word));
        memcpy(&pattern, sig, sizeof(pattern));
        memcpy(&bits, mask, sizeof(bits));
        if ((word & bits) != pattern) return false;
        buf += sizeof(word);
        sig += sizeof(pattern);
        mask += sizeof(bits);
        len -= sizeof(word);
    }
    for (size_t i = 0; i < len; i++)
        if ((buf[i] & mask[i]) != sig[i]) return false;
    return true;
}

static guint callsite_hash(gconstpointer key)
{
    const CallsiteData *site = key;
    uint64_t h = (site->insn_vaddr * UINT64_C(0x9e3779b185ebca87)) ^ site->tb_vaddr;
    return (guint)(h ^ (h >> 32)) ^ site->matches;
}

static gboolean same_callsite(gconstpointer first, gconstpointer second)
{
    const CallsiteData *left = first, *right = second;
    return left->matches == right->matches && left->insn_vaddr == right->insn_vaddr &&
           left->tb_vaddr == right->tb_vaddr && left->verify == right->verify &&
           left->size == right->size &&
           memcmp(left->bytes, right->bytes, left->size) == 0;
}

/* Each distinct, executed fragment gets a single event per address space.
 * Keep translated sites separate from the bounded run-wide set so a TB
 * flush cannot erase a finding or leave an execution callback dangling. */
typedef struct {
    uint64_t space;
    char *description;
} CryptoKey;

typedef struct CryptoSite {
    uint64_t pc, last_space, serial;
    char *description;
} CryptoSite;

static inline qemu_plugin_u64 crypto_slot(const CryptoSite *site)
{
    return (qemu_plugin_u64){ crypto_slots, (site->serial % CRYPTO_SLOTS) * sizeof(uint64_t) };
}

/* A fork can resume in a TB inherited from the parent, including its
 * conditional instrumentation. Clear that vCPU's cache before guest code. */
static void crypto_syscall_return(unsigned vcpu, int64_t nr, int64_t ret, void *unused)
{
    (void)nr;
    (void)ret;
    (void)unused;
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) {
        memset(qemu_plugin_scoreboard_find(crypto_slots, vcpu), 0, sizeof(uint64_t) * (CRYPTO_SLOTS + 1));
        reset_child_state();
    }
}

static guint crypto_key_hash(gconstpointer ptr)
{
    const CryptoKey *key = ptr;
    return g_str_hash(key->description) ^ (guint)key->space ^ (guint)(key->space >> 32);
}

static gboolean crypto_key_equal(gconstpointer a, gconstpointer b)
{
    const CryptoKey *x = a, *y = b;
    return x->space == y->space && !strcmp(x->description, y->description);
}

static void crypto_key_free(gpointer ptr)
{
    CryptoKey *key = ptr;
    g_ref_string_release(key->description);
    g_free(key);
}

static void crypto_site_free(gpointer ptr)
{
    CryptoSite *site = ptr;
    g_ref_string_release(site->description);
    g_free(site);
}

static inline uint64_t crypto_space(uint64_t cr3)
{
    /* Zero denotes a fresh site. PCID and the no-flush bit are not part
     * of the page-table root. */
    return (cr3 & UINT64_C(0x7ffffffffffff000)) | 1;
}

/* Return whether later sites in this traversal still need their own checks.
 * Only a definite exclusion can suppress a whole group. Do not retain a
 * negative decision across TB visits, module loads or context changes. */
static bool crypto_visit(unsigned vcpu, CryptoSite *site, const CryptoSite *last)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    if (STAT_LOAD(crypto_matches) >= crypto_limit ||
        (!system_emulation && STAT_LOAD(site->last_space) == (uint64_t)host_pid)) {
        if (crypto_slots) qemu_plugin_u64_set(crypto_slot(site), vcpu, site->serial);
        return true;
    }
    RegisterCache regs;
    regs.valid = 0;
    g_auto(GuestContext) ctx = { .rip = site->pc, .regs = &regs };
    uint64_t space = (uint64_t)host_pid;
    if (system_emulation) {
        uint64_t cr3 = 0;
        read_reg(reg_cr3, &regs, &cr3);
        space = crypto_space(cr3);
        if (STAT_LOAD(site->last_space) == space) return true;
    }
    resolve_guest_context(&ctx);
    if (crypto_process && g_strcmp0(crypto_process, ctx.process_folded))
        return !last || !ctx.process_folded || !peb_cfg.ttl_us;
    if (crypto_module && g_strcmp0(crypto_module, ctx.module_folded))
        return !last || !ctx.module_folded || !peb_cfg.ttl_us ||
               last->pc < ctx.base || last->pc - ctx.base >= ctx.module_size;
    CryptoKey lookup = {space, site->description};
    g_mutex_lock(&crypto_mutex);
    uint64_t number = 0;
    if (STAT_LOAD(crypto_matches) < crypto_limit && !g_hash_table_contains(crypto_seen, &lookup)) {
        CryptoKey *stored = g_new(CryptoKey, 1);
        *stored = (CryptoKey){space, g_ref_string_acquire(site->description)};
        g_hash_table_add(crypto_seen, stored);
        number = __atomic_add_fetch(&crypto_matches, 1, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&site->last_space, space, __ATOMIC_RELAXED);
    g_mutex_unlock(&crypto_mutex);
    if (crypto_slots) qemu_plugin_u64_set(crypto_slot(site), vcpu, site->serial);
    if (!number) return true;

    g_autoptr(GString) json = g_string_sized_new(256 + strlen(site->description));
    g_string_append_printf(json, "{\"event\":\"crypto_match\",\"schema_version\":2,\"ts\":%lld,"
                           "\"match\":%llu,\"vcpu\":%u,\"rip\":\"0x%llx\",\"cr3\":\"0x%llx\"",
                           (long long)g_get_real_time(), (unsigned long long)number, vcpu,
                           (unsigned long long)ctx.rip, (unsigned long long)ctx.cr3);
    if (!system_emulation) g_string_append_printf(json, ",\"host_pid\":%d", (int)host_pid);
    append_context(json, NULL, &ctx);
    g_string_append(json, site->description);
    g_string_append_c(json, '}');
    log_json_line(json->str);
    return true;
}

typedef struct {
    struct qemu_plugin_insn *insn;
    CryptoSite *site;
    unsigned order;
} CryptoRef;

typedef struct {
    unsigned used;
    char ids[64][32];
    GArray *refs;
} CryptoBlock;

static inline qemu_plugin_u64 crypto_progress(void)
{
    return (qemu_plugin_u64){ crypto_slots, sizeof(uint64_t) * CRYPTO_SLOTS };
}

/* Only linux-user without PEB inspection can take this path. No register
 * reads are needed, including on an exception, vCPU exit or code flush. */
static void crypto_drain(unsigned vcpu, void *unused)
{
    (void)unused;
    uint64_t progress = qemu_plugin_u64_get(crypto_progress(), vcpu);
    if (!progress || progress > CRYPTO_RECEIPTS) return;
    qemu_plugin_u64_set(crypto_progress(), vcpu, 0);
    CryptoReceipt *end = crypto_batches + progress - 1;
    for (CryptoReceipt *p = end - end->index; p <= end; p++) crypto_visit(vcpu, p->site, NULL);
}

static void crypto_drain_all(void)
{
    int n = qemu_plugin_num_vcpus();
    for (int i = 0; i < n; i++) crypto_drain((unsigned)i, NULL);
}

static void crypto_discon(unsigned vcpu, enum qemu_plugin_discon_type type, uint64_t from,
                          uint64_t to, void *unused)
{
    (void)type;
    (void)from;
    (void)to;
    crypto_drain(vcpu, unused);
}

static void crypto_exec(unsigned vcpu, void *data)
{
    if (crypto_slots && crypto_batches) crypto_drain(vcpu, NULL);
    crypto_visit(vcpu, data, NULL);
}

static void crypto_instrument(struct qemu_plugin_insn *insn, CryptoSite *site)
{
    if (crypto_slots) {
        qemu_plugin_register_vcpu_insn_exec_cond_cb(insn, crypto_exec,
            peb_cfg.enabled ? QEMU_PLUGIN_CB_R_REGS : QEMU_PLUGIN_CB_NO_REGS,
            QEMU_PLUGIN_COND_NE, crypto_slot(site), site->serial, site);
    } else {
        /* Different processes can share a system-mode TB. Check CR3. */
        qemu_plugin_register_vcpu_insn_exec_cb(insn, crypto_exec, QEMU_PLUGIN_CB_R_REGS, site);
    }
}

static void crypto_batch_exec(unsigned vcpu, void *data)
{
    CryptoReceipt *end = data;
    for (CryptoReceipt *p = end - end->index; p <= end; p++) crypto_visit(vcpu, p->site, NULL);
    qemu_plugin_u64_set((qemu_plugin_u64){crypto_slots, (end->serial % CRYPTO_SLOTS) * sizeof(uint64_t)},
                        vcpu, end->serial);
}

/* A system TB may be shared by multiple address spaces. The first
 * matched instruction in each traversal checks the current root. Only
 * skip previously reported sites when the entire group is known in that
 * space. A control-register change ends the x86 translation block.
 * On a miss, each site still requires its own dispatch and context check. */
static void crypto_check_group(unsigned vcpu, void *data)
{
    CryptoReceipt *end = data, *first = end - end->index;
    bool needed = false;
    if (STAT_LOAD(crypto_matches) < crypto_limit) {
        uint64_t cr3;
        if (!read_reg(reg_cr3, NULL, &cr3)) {
            needed = true;
        } else {
            uint64_t space = crypto_space(cr3);
            for (CryptoReceipt *p = first; p <= end; p++) {
                if (STAT_LOAD(p->site->last_space) != space) {
                    needed = true;
                    break;
                }
            }
        }
    }
    if (needed) needed = crypto_visit(vcpu, first->site, end->site);
    qemu_plugin_u64_set(qemu_plugin_scoreboard_u64(crypto_gate), vcpu, needed);
}

static gint crypto_order(gconstpointer a, gconstpointer b)
{
    const CryptoRef *x = a, *y = b;
    if (x->site->pc != y->site->pc) return x->site->pc < y->site->pc ? -1 : 1;
    return (int)x->order - (int)y->order;
}

/* An anchor in the group can stop execution, write a report or pause the
 * guest in the middle. Preserve its exact ordering with direct callbacks. */
static void crypto_instrument_block(GArray *refs)
{
    unsigned n = refs->len;
    CryptoRef *items = (CryptoRef *)refs->data;
    unsigned offset = 0;
    CryptoReceipt *receipts = NULL;
    bool group = n >= 3 && !watch_types && !trace_size && !signature_anchors && control_fd < 0;
    if (group) {
        g_array_sort(refs, crypto_order);
        for (int i = 0; i < num_anchors; i++) {
            if (!anchors[i].use_va || (anchors[i].target_va >= items[0].site->pc &&
                anchors[i].target_va <= items[n-1].site->pc)) {
                group = false;
                break;
            }
        }
    }
    if (group) {
        g_mutex_lock(&crypto_mutex);
        if (crypto_refs + n <= CRYPTO_RECEIPTS) {
            offset = crypto_refs;
            crypto_refs += n;
            receipts = crypto_batches + offset;
            receipts[n-1].serial = ++crypto_serial;
        }
        g_mutex_unlock(&crypto_mutex);
    }
    if (!receipts) {
        for (unsigned i = 0; i < n; i++) crypto_instrument(items[i].insn, items[i].site);
        return;
    }
    for (unsigned i = 0; i < n; i++) {
        receipts[i].site = items[i].site;
        receipts[i].index = i;
    }
    CryptoReceipt *last = receipts + n - 1;
    if (crypto_gate) {
        qemu_plugin_register_vcpu_insn_exec_cb(items[0].insn, crypto_check_group,
                                               QEMU_PLUGIN_CB_R_REGS, last);
        for (unsigned i = 1; i < n; i++)
            qemu_plugin_register_vcpu_insn_exec_cond_cb(items[i].insn, crypto_exec,
                QEMU_PLUGIN_CB_R_REGS, QEMU_PLUGIN_COND_NE,
                qemu_plugin_scoreboard_u64(crypto_gate), 0, items[i].site);
        return;
    }
    /* Each intermediate instruction records the reached prefix inline.
     * The last instruction publishes the complete group only on a cache
     * miss. If the TB exits early, drain only the recorded prefix before
     * another group can overwrite it. No speculative site is published. */
    qemu_plugin_register_vcpu_insn_exec_cond_cb(items[0].insn, crypto_drain,
        QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_COND_NE, crypto_progress(), 0, NULL);
    for (unsigned i = 0; i + 1 < n; i++)
        qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(items[i].insn,
            QEMU_PLUGIN_INLINE_STORE_U64, crypto_progress(), offset + i + 1);
    qemu_plugin_u64 slot = {crypto_slots, (last->serial % CRYPTO_SLOTS) * sizeof(uint64_t)};
    qemu_plugin_register_vcpu_insn_exec_cond_cb(items[n-1].insn, crypto_batch_exec,
        QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_COND_NE, slot, last->serial, last);
    qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(items[n-1].insn,
        QEMU_PLUGIN_INLINE_STORE_U64, crypto_progress(), 0);
}

static void crypto_register_match(const CryptoMatch *m, void *data)
{
    if (!m->count) return;
    CryptoBlock *block = data;
    if (crypto_compact) {
        for (unsigned i = 0; i < block->used; i++)
            if (!strcmp(block->ids[i], m->id)) return;
        if (block->used < G_N_ELEMENTS(block->ids))
            g_strlcpy(block->ids[block->used++], m->id, sizeof(block->ids[0]));
    }
    CryptoInsn *last = m->evidence[m->count-1];
    g_autoptr(GString) desc = g_string_sized_new(256 + m->count * 96);
    json_string(desc, "disas", last->text);
    g_string_append(desc, ",\"crypto\":{\"rule_id\":\"");
    append_json_escaped(desc, m->id);
    g_string_append_c(desc, '"');
    json_string(desc, "algorithm", m->algorithm);
    json_string(desc, "confidence", crypto_levels[m->level]);
    json_string(desc, "scope", m->level == CRYPTO_EXACT ? "instruction" :
                m->level == CRYPTO_HINT ? "operation" : "pattern");
    json_string(desc, "reason", m->reason);
    g_string_append(desc, ",\"evidence\":[");
    for (unsigned i = 0; i < m->count; i++) {
        const CryptoInsn *op = m->evidence[i];
        if (i) g_string_append_c(desc, ',');
        g_string_append(desc, "{\"rip\":");
        json_hex_u64(desc, op->pc);
        json_string(desc, "disas", op->text);
        json_string_start(desc, "bytes");
        append_hex_bytes(desc, op->bytes, op->size);
        g_string_append_c(desc, '"');
        if (op->op == OP_ROL)
            g_string_append_printf(desc, ",\"rol\":%u,\"bits\":%u", op->amount, op->width);
        if (op->op == OP_SHUFFLE) g_string_append(desc, ",\"unknown_shuffle\":true");
        g_string_append_c(desc, '}');
    }
    g_string_append(desc, "]}");
    g_mutex_lock(&crypto_mutex);
    CryptoSite *site = g_hash_table_lookup(crypto_sites, desc->str);
    if (!site) {
        /* Bound speculative translations too. They do not consume the
         * executed-match budget, and disappear when QEMU flushes the TBs. */
        if (g_hash_table_size(crypto_sites) >= MAX(1024, crypto_limit)) {
            STAT_ADD(crypto_site_overflow, 1);
            g_mutex_unlock(&crypto_mutex);
            return;
        }
        site = g_new0(CryptoSite, 1);
        site->pc = last->pc;
        site->serial = ++crypto_serial;
        site->description = g_ref_string_new(desc->str);
        g_hash_table_insert(crypto_sites, site->description, site);
    }
    g_mutex_unlock(&crypto_mutex);
    if (!crypto_batches) {
        crypto_instrument(last->insn, site);
        return;
    }
    if (!block->refs) block->refs = g_array_sized_new(false, false, sizeof(CryptoRef), 8);
    CryptoRef ref = {last->insn, site, block->refs->len};
    g_array_append_val(block->refs, ref);
}

typedef struct {
    struct qemu_plugin_insn *insn;
    uint8_t bytes[16], size, probe;
} CryptoRaw;

#ifdef ANCHOR_WITH_CAPSTONE
/* QEMU's one-off disassembler can open a fresh decoder for each call.
 * Reuse one local decoder per candidate block. Only use the header ABI
 * we built with, and always respect QEMU's instruction boundaries. */
static struct {
    void *handle;
    __typeof__(&cs_open) open;
    __typeof__(&cs_close) close;
    __typeof__(&cs_option) option;
    __typeof__(&cs_malloc) alloc;
    __typeof__(&cs_free) destroy;
    __typeof__(&cs_disasm_iter) next;
} decoder;

static void load_decoder(void)
{
    void *lib = dlopen("libcapstone.so." G_STRINGIFY(CS_API_MAJOR), RTLD_LOCAL | RTLD_NOW);
    if (!lib) return;
#define LOAD_CS(field, name) decoder.field = (__typeof__(&name))dlsym(lib, #name)
    LOAD_CS(open, cs_open);
    LOAD_CS(close, cs_close);
    LOAD_CS(option, cs_option);
    LOAD_CS(alloc, cs_malloc);
    LOAD_CS(destroy, cs_free);
    LOAD_CS(next, cs_disasm_iter);
#undef LOAD_CS
    if (!decoder.open || !decoder.close || !decoder.option || !decoder.alloc ||
        !decoder.destroy || !decoder.next) {
        dlclose(lib);
        return;
    }
    decoder.handle = lib;
}
#endif

static void scan_crypto(struct qemu_plugin_tb *tb)
{
    size_t count = qemu_plugin_tb_n_insns(tb);
    CryptoRaw local[STACK_TB_INSNS];
    g_autofree CryptoRaw *extra = count > STACK_TB_INSNS ? g_new(CryptoRaw, count) : NULL;
    CryptoRaw *raw = extra ? extra : local;
    unsigned rotations = 0, shuffles = 0, tables = 0, masks = 0, lefts = 0, rights = 0;
    bool hardware = false;
    for (size_t i = 0; i < count; i++) {
        CryptoRaw *r = &raw[i];
        r->insn = qemu_plugin_tb_get_insn(tb, i);
        r->size = (uint8_t)qemu_plugin_insn_data(r->insn, r->bytes, sizeof(r->bytes));
        r->probe = crypto_probe(r->bytes, r->size);
        hardware |= r->probe == CHECK_ISA;
        rotations += r->probe == CHECK_ROTATION;
        lefts += r->probe == CHECK_LEFT;
        rights += r->probe == CHECK_RIGHT;
        shuffles += r->probe == CHECK_SHUFFLE;
        tables += r->probe == CHECK_TABLE;
        masks += r->probe == CHECK_MASK;
    }
    rotations += MIN(lefts, rights);
    bool software = (crypto_minimum < CRYPTO_EXACT && ((rotations >= 2 && count >= 5) || masks >= 2)) ||
                    (crypto_minimum <= CRYPTO_PARTIAL && (shuffles >= 8 || tables >= 16));
    if (!hardware && !software) return;
    CryptoBlock block;
    block.used = 0;
    block.refs = NULL;
    /* A named ISA instruction is self-contained. Only software patterns
     * need instruction nodes and strings for the entire candidate block. */
    CryptoInsn *ops = software ? g_new0(CryptoInsn, count) : NULL;
#ifdef ANCHOR_WITH_CAPSTONE
    csh handle = 0;
    cs_insn *decoded = NULL;
    cs_mode mode = guest_max_addr == UINT32_MAX ? CS_MODE_32 : CS_MODE_64;
    /* In system mode the actual code segment can also be 16-bit. Use the
     * emulator's disassembler there, which knows the live translation mode. */
    if (!system_emulation && decoder.handle && decoder.open(CS_ARCH_X86, mode, &handle) == CS_ERR_OK &&
        decoder.option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT) == CS_ERR_OK)
        decoded = decoder.alloc(handle);
#endif
    size_t start = 0;
    uint64_t next = 0;
    for (size_t i = 0; i < count; i++) {
        if (!software && raw[i].probe != CHECK_ISA) continue;
        CryptoInsn single;
        CryptoInsn *op = software ? &ops[i] : &single;
        if (!software) single = (CryptoInsn){0};
        op->insn = raw[i].insn;
        op->pc = qemu_plugin_insn_vaddr(op->insn);
        op->size = raw[i].size;
        memcpy(op->bytes, raw[i].bytes, op->size);
#ifdef ANCHOR_WITH_CAPSTONE
        const uint8_t *bytes = op->bytes;
        size_t left = op->size;
        uint64_t address = op->pc;
        if (decoded && decoder.next(handle, &bytes, &left, &address, decoded) && !left && *decoded->mnemonic)
            op->text = g_strconcat(decoded->mnemonic, " ", decoded->op_str, NULL);
#endif
        if (!op->text) op->text = qemu_plugin_insn_disas(op->insn);
        if (op->text) g_strstrip(op->text);
        if (raw[i].probe == CHECK_ISA)
            crypto_isa(op, crypto_minimum, crypto_register_match, &block);
        if (!software) {
            g_free(op->text);
            continue;
        }
        if (!op->text || !*op->text || (i && op->pc != next)) {
            if (i >= start + 4)
                crypto_software(ops + start, i - start, crypto_minimum, crypto_register_match, &block);
            start = i + (!op->text || !*op->text);
        }
        next = op->pc + op->size;
    }
    if (software && count >= start + 4)
        crypto_software(ops + start, count - start, crypto_minimum, crypto_register_match, &block);
    if (block.refs) {
        crypto_instrument_block(block.refs);
        g_array_unref(block.refs);
    }
    if (ops) {
        for (size_t i = 0; i < count; i++) g_free(ops[i].text);
        g_free(ops);
    }
#ifdef ANCHOR_WITH_CAPSTONE
    if (decoded) decoder.destroy(decoded, 1);
    if (handle) decoder.close(&handle);
#endif
}

static void flush_callsites(void *userdata)
{
    (void)userdata;
    g_hash_table_remove_all(callsite_pool);
    if (crypto_batches) {
        if (crypto_slots) crypto_drain_all();
        crypto_refs = 0;
    }
    if (crypto_sites) g_hash_table_remove_all(crypto_sites);
}

static void register_candidates(struct qemu_plugin_insn *insn, uint64_t addr, uint64_t tb_addr,
                                uint32_t active, const uint8_t *bytes, size_t available)
{
    uint32_t candidates = by_address[addr & 255];
    if (available) {
        uint32_t sigs = by_first_byte[bytes[0]];
        if (available > 1) sigs &= by_second_byte[bytes[1]];
        candidates |= sigs;
    }
    candidates &= active;
    if (!candidates) return;
    CallsiteData key = { .insn_vaddr = addr, .tb_vaddr = tb_addr };
    while (candidates) {
        unsigned index = (unsigned)__builtin_ctz(candidates);
        candidates &= candidates - 1;
        const AnchorConfig *anchor = &anchors[index];
        if (anchor->use_va) {
            if (anchor->target_va != addr) continue;
        } else if (anchor->use_rva) {
            /* Windows images are page aligned. Verify module, process and
             * the complete RVA in the execution callback, before sampling. */
            if ((addr & (PAGE_SIZE_FALLBACK - 1)) !=
                (anchor->target_rva & (PAGE_SIZE_FALLBACK - 1))) continue;
        } else if (!available || (available < anchor->sig_len && !anchor->cross_tb) ||
                   !match_masked(bytes, anchor->sig, anchor->mask, MIN(available, anchor->sig_len))) {
            continue;
        }

        uint32_t bit = UINT32_C(1) << index;
        key.matches |= bit;
        if (anchor->use_sig && available < anchor->sig_len) key.verify |= bit;
    }
    if (!key.matches) return;
    if (available) {
        size_t size = qemu_plugin_insn_size(insn);
        key.size = MIN(MIN(size, available), sizeof(key.bytes));
        memcpy(key.bytes, bytes, key.size);
    } else {
        key.size = qemu_plugin_insn_data(insn, key.bytes, sizeof(key.bytes));
    }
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
    const AnchorConfig *only = !(key.matches & (key.matches - 1)) ?
                               &anchors[__builtin_ctz(key.matches)] : NULL;
    if (only && only->simple_stride && only->vcpu_attempt && !only->max_count && !key.verify) {
        qemu_plugin_u64 count = qemu_plugin_scoreboard_u64_in_struct(
            only->vcpu_attempt, VcpuAttempts, count);
        qemu_plugin_u64 visits = qemu_plugin_scoreboard_u64_in_struct(
            only->vcpu_attempt, VcpuAttempts, visits);
        qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(insn, QEMU_PLUGIN_INLINE_ADD_U64,
                                                            visits, 1);
        qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(insn, QEMU_PLUGIN_INLINE_ADD_U64,
                                                            count, 1);
        qemu_plugin_register_vcpu_insn_exec_cond_cb(insn, on_anchor_exec, QEMU_PLUGIN_CB_R_REGS,
                                                   QEMU_PLUGIN_COND_EQ, count, 1, site);
    } else if (only && only->exhausted) {
        qemu_plugin_register_vcpu_insn_exec_cond_cb(insn, on_anchor_exec, QEMU_PLUGIN_CB_R_REGS,
            QEMU_PLUGIN_COND_EQ, qemu_plugin_scoreboard_u64(only->exhausted), 0, site);
    } else {
        qemu_plugin_register_vcpu_insn_exec_cb(insn, on_anchor_exec, QEMU_PLUGIN_CB_R_REGS, site);
    }
}

typedef struct {
    struct qemu_plugin_insn *insn;
    uint64_t addr;
    size_t offset;
} InsnInfo;

/* Install on cached code too, even if the range is not armed yet. */
static void instrument_watch(struct qemu_plugin_insn *insn, uint64_t addr)
{
    qemu_plugin_register_vcpu_mem_cb(insn, memory_access,
        system_emulation || peb_cfg.enabled ? QEMU_PLUGIN_CB_R_REGS : QEMU_PLUGIN_CB_NO_REGS,
        (enum qemu_plugin_mem_rw)watch_types, (void *)(uintptr_t)addr);
}

static void scan_signatures(struct qemu_plugin_tb *tb, size_t count, uint64_t tb_addr, uint32_t active)
{
    InsnInfo stack_info[STACK_TB_INSNS];
    uint8_t stack_bytes[STACK_TB_INSNS * 16];
    g_autofree InsnInfo *heap_info = count > STACK_TB_INSNS ? g_new(InsnInfo, count) : NULL;
    g_autofree uint8_t *heap_bytes = count > STACK_TB_INSNS ? g_malloc_n(count, 16) : NULL;
    InsnInfo *info = heap_info ? heap_info : stack_info;
    uint8_t *bytes = heap_bytes ? heap_bytes : stack_bytes;
    size_t pending = 0, used = 0;
    uint64_t next = 0;
    for (size_t i = 0; i <= count; i++) {
        struct qemu_plugin_insn *insn = i < count ? qemu_plugin_tb_get_insn(tb, i) : NULL;
        uint64_t addr = insn ? qemu_plugin_insn_vaddr(insn) : 0;
        if (!insn || addr != next) {
            /* Never join bytes across a noncontiguous translation. */
            for (size_t j = 0; j < pending; j++)
                register_candidates(info[j].insn, info[j].addr, tb_addr, active,
                                    bytes + info[j].offset, used - info[j].offset);
            if (!insn) break;
            pending = used = 0;
        }
        if (watch_types) instrument_watch(insn, addr);
        size_t size = qemu_plugin_insn_data(insn, bytes + used, 16);
        uint32_t possible = by_address[addr & 255] | (size ? by_first_byte[bytes[used]] : 0);
        if (possible & active) info[pending++] = (InsnInfo){ insn, addr, used };
        next = addr + size;
        used += size;
    }
}

static void vcpu_tb_trans_cb(struct qemu_plugin_tb *tb, void *userdata)
{
    (void)userdata;
    if (G_UNLIKELY(crypto_enabled && STAT_LOAD(crypto_matches) < crypto_limit))
        scan_crypto(tb);
    /* With live controls a disabled anchor may be rearmed while this TB
     * is already cached, so it must retain its execution callback. */
    uint32_t active = control_fd >= 0 ? configured_anchors : (STAT_LOAD(active_anchors) | linked_targets);
    if (!active && !trace_size && !watch_types) return;
    uint64_t tb_addr = qemu_plugin_tb_vaddr(tb);
    if (trace_size) {
        enum qemu_plugin_cb_flags flags = system_emulation ? QEMU_PLUGIN_CB_R_REGS : QEMU_PLUGIN_CB_NO_REGS;
        if (trace_always) {
            qemu_plugin_register_vcpu_tb_exec_cb(tb, record_tb, flags, (void *)(uintptr_t)tb_addr);
        } else {
            qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, record_tb, flags,
                history_anchors ? QEMU_PLUGIN_COND_EQ : QEMU_PLUGIN_COND_NE,
                qemu_plugin_scoreboard_u64(trace_slots), 0, (void *)(uintptr_t)tb_addr);
        }
    }
    if (!active && !watch_types) return;
    size_t count = qemu_plugin_tb_n_insns(tb);
    if (active & signature_anchors) {
        scan_signatures(tb, count, tb_addr, active);
        return;
    }
    for (size_t i = 0; i < count; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t addr = qemu_plugin_insn_vaddr(insn);
        if (watch_types) instrument_watch(insn, addr);
        if (by_address[addr & 255] & active)
            register_candidates(insn, addr, tb_addr, active, NULL, 0);
    }
}

static void index_anchor(AnchorConfig *anchor)
{
    if (anchor->source || anchor->onchange || anchor->watch_thread || anchor->every_per_vcpu)
        thread_state = true;
    uint32_t bit = UINT32_C(1) << anchor->id;
    if (anchor->history) {
        history_anchors |= bit;
        if (control_path || anchor->source || (anchor->enabled && !anchor->max_count))
            trace_always = true;
    }
    if (anchor->history || anchor->history_after)
        trace_size = MAX(trace_size, MAX(anchor->history, anchor->history_after) + 1);
    if (anchor->watch) {
        if (!anchor->watchmode) anchor->watchmode = QEMU_PLUGIN_MEM_W;
        watch_types |= anchor->watchmode;
        anchor->ranges = g_ptr_array_new_with_free_func(free_range);
    }
    configured_anchors |= bit;
    if (anchor->enabled && !anchor->source) active_anchors |= bit;
    if (anchor->source) anchor->frames = g_hash_table_new_full(flow_hash, flow_equal, g_free,
                                                              (GDestroyNotify)g_ptr_array_unref);
    if (anchor->onchange) anchor->last_values = g_hash_table_new_full(flow_hash, flow_equal,
                                                                      NULL, g_free);
    if (anchor->use_va || anchor->use_rva) {
        uint64_t address = anchor->use_rva ? anchor->target_rva : anchor->target_va;
        by_address[address & 255] |= bit;
    } else {
        signature_anchors |= bit;
        if (anchor->sig_len > 1 && anchor->mask[1]) {
            by_second_byte[anchor->sig[1]] |= bit;
        } else {
            for (size_t byte = 0; byte < G_N_ELEMENTS(by_second_byte); byte++)
                by_second_byte[byte] |= bit;
        }
        if (anchor->mask[0]) {
            by_first_byte[anchor->sig[0]] |= bit;
        } else {
            for (size_t byte = 0; byte < G_N_ELEMENTS(by_first_byte); byte++) {
                by_first_byte[byte] |= bit;
            }
        }
    }
    anchor->simple_stride = anchor->every_n > 1 && anchor->max_count != 1 && !control_path &&
        !anchor->condition && !anchor->needs_context && !anchor->after_sec && !anchor->expect &&
        !(anchor->user_only && system_emulation);
    if (!control_path && !anchor->source && anchor->max_count)
        anchor->exhausted = qemu_plugin_scoreboard_new(sizeof(uint64_t));
    if (anchor->every_per_vcpu && anchor->every_n > 1) {
        anchor->vcpu_attempt = qemu_plugin_scoreboard_new(sizeof(VcpuAttempts));
    }
}

static const char *explain_anchor(const AnchorConfig *ac)
{
    const AnchorStats *s = &ac->stats;
    if (ac->source ? ac->blocked : !ac->enabled) return "disabled";
    if (STAT_LOAD(ac->watching)) return "watch_armed";
    if (STAT_LOAD(s->watch_errors)) return "watch_error";
    if (STAT_LOAD(s->write_errors)) return "write_failed";
    if (STAT_LOAD(s->read_errors)) return "read_failed";
    if (ac->max_count && STAT_LOAD(s->hits) >= ac->max_count) return "count_exhausted";
    if (ac->source && !STAT_LOAD(ac->pending)) return "waiting_for_source";
    if (STAT_LOAD(s->change_errors)) return "onchange_unreadable";
    if (STAT_LOAD(s->no_frame) && !STAT_LOAD(s->hits)) return "different_thread";
    if (STAT_LOAD(s->hits)) return "active";
    if (STAT_LOAD(s->sampled_out)) return "sampled_out";
    if (STAT_LOAD(s->cond_eval_errors)) return "condition_unreadable";
    if (STAT_LOAD(s->cond_rejected)) return "condition_false";
    if (STAT_LOAD(s->expect_unreadable)) return "expected_bytes_unreadable";
    if (STAT_LOAD(s->expect_mismatch)) return "expected_bytes_mismatch";
    if (STAT_LOAD(s->tid_filtered)) return "tid_mismatch";
    if (STAT_LOAD(s->pid_filtered)) return "pid_mismatch";
    if (STAT_LOAD(s->rva_filtered)) return "rva_mismatch";
    if (STAT_LOAD(s->process_filtered)) return "process_mismatch";
    if (STAT_LOAD(s->module_filtered)) return "module_mismatch";
    if (STAT_LOAD(s->privilege_filtered)) return "not_user_mode";
    if (STAT_LOAD(s->time_filtered)) return "before_after";
    if (STAT_LOAD(s->boundary_unreadable)) return "signature_unreadable";
    if (STAT_LOAD(s->boundary_mismatch)) return "signature_mismatch";
    return "no_execution_match";
}

static void append_statistics(GString *json, uint32_t mask)
{
    if (crypto_enabled) {
        uint64_t n = STAT_LOAD(crypto_matches);
        g_string_append_printf(json, ",\"crypto_matches\":%llu,\"crypto_limit_reached\":%s,"
                               "\"crypto_site_overflow\":%llu", (unsigned long long)n,
                               n >= crypto_limit ? "true" : "false",
                               (unsigned long long)STAT_LOAD(crypto_site_overflow));
    }
    bool running = g_atomic_int_get(&writer_running);
    if (running) g_mutex_lock(&writer_mutex);
    uint64_t queued = writer_bytes, peak = writer_peak_bytes;
    if (running) g_mutex_unlock(&writer_mutex);
    g_string_append_printf(json, ",\"dedup_entries\":%llu,\"dedup_evictions\":%llu",
                           (unsigned long long)STAT_LOAD(dedup_entries),
                           (unsigned long long)STAT_LOAD(dedup_evictions));
    g_string_append_printf(json, ",\"peb_walks\":%llu,\"queue_bytes\":%llu,"
                           "\"queue_peak_bytes\":%llu,\"anchors\":[",
                           (unsigned long long)STAT_LOAD(peb_walk_total),
                           (unsigned long long)queued, (unsigned long long)peak);
    bool comma = false;
    for (int i = 0; i < num_anchors; i++) {
        uint32_t bit = UINT32_C(1) << i;
        if (!(mask & bit)) continue;
        const AnchorConfig *ac = &anchors[i];
        g_string_append_printf(json, "%s{\"id\":%d,\"enabled\":%s,\"active\":%s,\"generation\":%llu",
                               comma ? "," : "", i, ac->enabled ? "true" : "false",
                               STAT_LOAD(active_anchors) & bit ? "true" : "false",
                               (unsigned long long)ac->generation);
        if (ac->name) json_string(json, "name", ac->name);
        json_string(json, "reason", explain_anchor(ac));
#define EMIT_STAT(field) g_string_append_printf(json, ",\"" #field "\":%llu", \
                                                (unsigned long long)STAT_LOAD(ac->stats.field))
        EMIT_STAT(candidates);
        EMIT_STAT(boundary_checks);
        EMIT_STAT(boundary_mismatch);
        EMIT_STAT(boundary_unreadable);
        if (ac->expect) {
            EMIT_STAT(expect_checks);
            EMIT_STAT(expect_mismatch);
            EMIT_STAT(expect_unreadable);
        }
        EMIT_STAT(time_filtered);
        EMIT_STAT(privilege_filtered);
        EMIT_STAT(module_filtered);
        EMIT_STAT(process_filtered);
        EMIT_STAT(rva_filtered);
        EMIT_STAT(pid_filtered);
        EMIT_STAT(tid_filtered);
        EMIT_STAT(unchanged);
        EMIT_STAT(change_errors);
        EMIT_STAT(no_frame);
        EMIT_STAT(save_errors);
        EMIT_STAT(link_overflow);
        EMIT_STAT(watch_events);
        EMIT_STAT(watch_errors);
        if (ac->watch) g_string_append_printf(json, ",\"watching\":%llu",
                                              (unsigned long long)STAT_LOAD(ac->watching));
        if (ac->source) g_string_append_printf(json, ",\"pending\":%llu",
                                                (unsigned long long)STAT_LOAD(ac->pending));
        EMIT_STAT(filtered);
        EMIT_STAT(cond_rejected);
        EMIT_STAT(cond_eval_errors);
        EMIT_STAT(eligible);
        EMIT_STAT(sampled_out);
        EMIT_STAT(hits);
        EMIT_STAT(read_errors);
        EMIT_STAT(write_errors);
        EMIT_STAT(write_retries);
        EMIT_STAT(partial_reads);
        EMIT_STAT(stored);
        EMIT_STAT(duplicates);
        EMIT_STAT(bytes_read);
        EMIT_STAT(bytes_reused);
        EMIT_STAT(compact_captures);
        EMIT_STAT(bytes_stored);
        EMIT_STAT(exec_us);
        EMIT_STAT(processing_us);
#undef EMIT_STAT
        g_string_append_c(json, '}');
        comma = true;
    }
    g_string_append_c(json, ']');
}

static uint32_t control_mask(const char *target)
{
    if (!strcmp(target, "all") || !strcmp(target, "*")) return configured_anchors;
    for (int i = 0; i < num_anchors; i++) {
        char number[16];
        g_snprintf(number, sizeof(number), "%d", i);
        if (!strcmp(number, target) || !g_strcmp0(anchors[i].name, target))
            return UINT32_C(1) << i;
    }
    return 0;
}

/* The control thread never calls into QEMU. Scoreboard entries are reset
 * lazily by the owning vCPU when their generation changes. */
static char *run_control_command(char *line)
{
    char *command = g_strstrip(line);
    char *target = strpbrk(command, " \t");
    if (target) {
        *target++ = '\0';
        target = g_strstrip(target);
    }
    bool why = !strcmp(command, "why");
    bool stats = why || !strcmp(command, "stats");
    bool reset = !strcmp(command, "reset");
    bool unwatch = !strcmp(command, "unwatch");
    bool enable = !strcmp(command, "enable");
    if (!stats && !reset && !enable && !unwatch && strcmp(command, "disable"))
        return g_strdup("{\"ok\":false,\"error\":\"unknown_command\"}\n");
    if (!stats && !target)
        return g_strdup("{\"ok\":false,\"error\":\"missing_anchor\"}\n");
    uint32_t mask = target ? control_mask(target) : configured_anchors;
    if (!mask) return g_strdup("{\"ok\":false,\"error\":\"unknown_anchor\"}\n");

    GString *json = g_string_new("{\"ok\":true,\"schema_version\":2");
    if (why) json_string(json, "command", "why");
    if (!stats) {
        g_rw_lock_writer_lock(&control_gate);
        if (reset) flush_writer_queue();
        for (int i = 0; i < num_anchors; i++) {
            uint32_t bit = UINT32_C(1) << i;
            if (!(mask & bit)) continue;
            AnchorConfig *ac = &anchors[i];
            if (unwatch || reset || !enable) disarm_watches(ac);
            if (unwatch) continue;
            if (reset) {
                if (trace_rings) {
                    for (guint n = 0; n < trace_rings->len; n++) {
                        TraceRing *ring = g_ptr_array_index(trace_rings, n);
                        ring->floor[i] = ring->seq;
                    }
                }
                ac->generation++;
                ac->stats = (AnchorStats){ 0 };
                reset_changes(ac);
                discard_frames(ac);
                discard_frames(ac->target);
                reset_stream(&ac->primary);
                for (guint j = 0; ac->dumps && j < ac->dumps->len; j++)
                    reset_stream(g_ptr_array_index(ac->dumps, j));
            } else {
                ac->enabled = enable;
                ac->blocked = !enable;
                if (!enable) discard_frames(ac);
            }
            refresh_active(ac);
        }
    }
    append_statistics(json, mask);
    if (!stats) g_rw_lock_writer_unlock(&control_gate);
    g_string_append(json, "}\n");
    return g_string_free(json, FALSE);
}

static void serve_control_client(int fd)
{
    char line[512];
    size_t used = 0;
    gint64 deadline = g_get_monotonic_time() + 500000;
    while (used < sizeof(line) - 1 && !g_atomic_int_get(&control_stopping)) {
        gint64 remaining = deadline - g_get_monotonic_time();
        if (remaining <= 0) return;
        if (!wait_fd_readable_or_hup(fd, (int)MIN(50, (remaining + 999) / 1000))) continue;
        ssize_t n = recv(fd, line + used, sizeof(line) - 1 - used, 0);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (n <= 0 || memchr(line + used, '\0', (size_t)n)) return;
        char *end = memchr(line + used, '\n', (size_t)n);
        if (end) {
            *end = '\0';
            g_autofree char *reply = run_control_command(line);
            send_all_nonblock(fd, reply, strlen(reply), SOCK_TIMEOUT_MS);
            return;
        }
        used += (size_t)n;
    }
}

static gpointer control_main(gpointer unused)
{
    (void)unused;
    while (!g_atomic_int_get(&control_stopping)) {
        if (!wait_fd_readable_or_hup(control_fd, 250)) continue;
        int fd = accept4(control_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0) continue;
        serve_control_client(fd);
        close(fd);
    }
    return NULL;
}

static void unlink_control_socket(void)
{
    struct stat current;
    if (control_path && control_fd >= 0 && !lstat(control_path, &current) &&
        S_ISSOCK(current.st_mode) && current.st_ino == control_stat.st_ino &&
        current.st_dev == control_stat.st_dev) unlink(control_path);
}

static void stop_control(void)
{
    if (control_fd < 0) return;
    if (control_thread) {
        g_atomic_int_set(&control_stopping, 1);
        shutdown(control_fd, SHUT_RDWR);
        g_thread_join(control_thread);
        control_thread = NULL;
    }
    unlink_control_socket();
    close(control_fd);
    control_fd = -1;
}

static bool bind_control(void)
{
    if (!control_path) return true;
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    g_strlcpy(addr.sun_path, control_path, sizeof(addr.sun_path));
    control_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (control_fd < 0 || bind(control_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        lstat(control_path, &control_stat) || chmod(control_path, 0600) || listen(control_fd, 8)) {
        fprintf(stderr, "[anchor] Cannot open control socket %s: %s\n", control_path, g_strerror(errno));
        stop_control();
        return false;
    }
    return true;
}

/* QEMU linux-user stops the other vCPUs around fork(). Quiesce our own
 * writer and prevent a control reset while its process state is copied.
 * Only the parent keeps the listener and writer. The child writes inline,
 * and never touches their inherited locks or unlinks the parent's socket. */
static void before_user_fork(void)
{
    if (control_fd >= 0) g_rw_lock_writer_lock(&control_gate);
    flush_writer_queue();
}

static void after_user_fork_parent(void)
{
    if (control_fd >= 0) g_rw_lock_writer_unlock(&control_gate);
}

static void after_user_fork_child(void)
{
    host_pid = getpid();
    fork_child = true;
    g_atomic_int_set(&child_needs_reset, 1);
    if (control_fd >= 0) close(control_fd);
    control_fd = -1;
    control_thread = NULL;
    writer_thread = NULL;
    writer_running = 0;
}

static void free_config(void)
{
    for (int index = 0; index < num_anchors; index++) {
        AnchorConfig *anchor = &anchors[index];
        g_free(anchor->name);
        g_free(anchor->enable_name);
        free_expr(anchor->onchange);
        free_expr(anchor->watch);
        free_expr(anchor->watchlen);
        g_clear_pointer(&anchor->ranges, g_ptr_array_unref);
        g_mutex_clear(&anchor->watch_mutex);
        g_clear_pointer(&anchor->saves, g_ptr_array_unref);
        g_clear_pointer(&anchor->last_values, g_hash_table_destroy);
        g_clear_pointer(&anchor->frames, g_hash_table_destroy);
        g_free(anchor->module);
        g_free(anchor->process);
        g_strfreev(anchor->selected_regs);
        g_free(anchor->selected_entries);
        g_clear_pointer(&anchor->values, g_ptr_array_unref);
        clear_stream(&anchor->primary);
        g_clear_pointer(&anchor->dumps, g_ptr_array_unref);
        g_mutex_clear(&anchor->diff_mutex);
        g_free(anchor->dumpva_expr);
        g_free(anchor->dumplen_expr);
        g_free(anchor->cond_expr);
        free_expr(anchor->dumpva);
        free_expr(anchor->dumplen);
        free_expr(anchor->condition);
    }
    num_anchors = 0;
    g_clear_pointer(&crypto_batches, g_free);
    g_clear_pointer(&crypto_sites, g_hash_table_destroy);
    g_clear_pointer(&crypto_seen, g_hash_table_destroy);
    g_clear_pointer(&crypto_module, g_free);
    g_clear_pointer(&crypto_process, g_free);
    g_clear_pointer(&dump_dir, g_free);
    g_clear_pointer(&log_path, g_free);
    g_clear_pointer(&report_path, g_free);
    if (report_remaining) {
        munmap(report_remaining, sizeof(*report_remaining));
        report_remaining = NULL;
    }
    if (report_fd >= 0) {
        if (fsync(report_fd)) fprintf(stderr, "[anchor] Cannot sync report: %s\n", g_strerror(errno));
        close(report_fd);
        report_fd = -1;
    }
    g_clear_pointer(&notify_sock_path, g_free);
    g_clear_pointer(&control_path, g_free);
#ifdef ANCHOR_WITH_OPENSSL
    if (crypto.handle) dlclose(crypto.handle);
#endif
}

static void plugin_atexit_cb(void *userdata)
{
    if (G_UNLIKELY(g_atomic_int_get(&child_needs_reset))) reset_child_state();
    (void)userdata;

    if (crypto_slots && crypto_batches) crypto_drain_all();
    stop_control();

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

    if (trace_rings) {
        for (guint i = 0; i < trace_rings->len; i++)
            close_trace(g_ptr_array_index(trace_rings, i), "plugin_exit");
        g_clear_pointer(&trace_rings, g_ptr_array_unref);
        qemu_plugin_scoreboard_free(trace_slots);
        trace_slots = NULL;
    }

    g_autoptr(GString) exit_json = g_string_new("{\"event\":\"plugin_exit\",\"schema_version\":2,"
                                               "\"status\":\"graceful\"");
    if (!system_emulation) g_string_append_printf(exit_json, ",\"host_pid\":%d", (int)host_pid);
    /* Retired vCPUs have already contributed their totals. Include the
     * final partial stride of every live vCPU before publishing statistics. */
    for (int i = 0; i < num_anchors; i++) {
        AnchorConfig *ac = &anchors[i];
        if (!ac->simple_stride) continue;
        if (ac->vcpu_attempt) {
            qemu_plugin_u64 visits = qemu_plugin_scoreboard_u64_in_struct(
                ac->vcpu_attempt, VcpuAttempts, visits);
            ac->stats.eligible += qemu_plugin_u64_sum(visits);
        }
        ac->stats.candidates = ac->stats.eligible;
        ac->stats.sampled_out = ac->stats.eligible -
                                (ac->max_count ? ac->stride_selected : ac->stats.hits);
    }
    append_statistics(exit_json, configured_anchors);
    g_string_append_c(exit_json, '}');
    __atomic_store_n(&active_anchors, 0, __ATOMIC_RELAXED);
    for (int a = 0; a < num_anchors; a++) {
        if (anchors[a].vcpu_attempt) qemu_plugin_scoreboard_free(anchors[a].vcpu_attempt);
        if (anchors[a].exhausted) qemu_plugin_scoreboard_free(anchors[a].exhausted);
    }
    log_json_line(exit_json->str);

    g_mutex_lock(&log_mutex);
    if (log_fd >= 0) {
        fsync(log_fd);
        close(log_fd);
        log_fd = -1;
    }
    g_mutex_unlock(&log_mutex);

#ifdef ANCHOR_WITH_CAPSTONE
    if (decoder.handle) dlclose(decoder.handle);
#endif
    if (crypto_gate) {
        qemu_plugin_scoreboard_free(crypto_gate);
        crypto_gate = NULL;
    }
    if (crypto_slots) {
        qemu_plugin_scoreboard_free(crypto_slots);
        crypto_slots = NULL;
    }
    if (callsite_pool) {
        g_hash_table_destroy(callsite_pool);
        callsite_pool = NULL;
    }
    for (size_t i = 0; i < G_N_ELEMENTS(peb_cache); i++)
        g_clear_pointer(&peb_cache[i].modules, g_ptr_array_unref);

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
    ac->enabled   = true;
    ac->cross_tb  = true;
    ac->watch_shadow = DEFAULT_WATCH_SHADOW;
    g_mutex_init(&ac->diff_mutex);
    g_mutex_init(&ac->watch_mutex);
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
    if (is_trigger_key && (cur->use_sig || cur->use_va || cur->use_rva)) {
        return alloc_new_anchor();
    }
    return cur;
}

static void apply_guest_bits_preset(int bits)
{
    if (bits == 32) {
        peb_cfg.guest_bits   = 32;
        peb_cfg.teb_peb_off  = 0x30;
        peb_cfg.teb_client_id_off = 0x20;
        peb_cfg.peb_image_off = 0x08;
        peb_cfg.peb_ldr_off  = 0x0c;
        peb_cfg.ldr_list_off = 0x0c;
        peb_cfg.ldr_base_off = 0x18;
        peb_cfg.ldr_size_off = 0x20;
        peb_cfg.ldr_name_off = 0x2c;
    } else {
        peb_cfg.guest_bits   = 64;
        peb_cfg.teb_peb_off  = 0x60;
        peb_cfg.teb_client_id_off = 0x40;
        peb_cfg.peb_image_off = 0x10;
        peb_cfg.peb_ldr_off  = 0x18;
        peb_cfg.ldr_list_off = 0x10;
        peb_cfg.ldr_base_off = 0x30;
        peb_cfg.ldr_size_off = 0x40;
        peb_cfg.ldr_name_off = 0x58;
    }
}

static bool valid_identifier(const char *name)
{
    if (!name || !*name || strlen(name) > 128 || !g_utf8_validate(name, -1, NULL) ||
        g_unichar_isdigit(g_utf8_get_char(name))) return false;
    for (const char *p = name; *p; p = g_utf8_next_char(p)) {
        gunichar c = g_utf8_get_char(p);
        if (!g_unichar_isalnum(c) && c != '_' && c != '-' && c != '.') return false;
    }
    return true;
}

static bool parse_size(const char *text, uint64_t *result)
{
    if (!text || !g_ascii_isdigit(text[0])) return false;
    char *end;
    errno = 0;
    uint64_t n = g_ascii_strtoull(text, &end, 0);
    if (errno) return false;
    unsigned shift;
    if (!*end || !g_ascii_strcasecmp(end, "B")) shift = 0;
    else if (!g_ascii_strcasecmp(end, "K") || !g_ascii_strcasecmp(end, "KiB")) shift = 10;
    else if (!g_ascii_strcasecmp(end, "M") || !g_ascii_strcasecmp(end, "MiB")) shift = 20;
    else if (!g_ascii_strcasecmp(end, "G") || !g_ascii_strcasecmp(end, "GiB")) shift = 30;
    else return false;
    if (n > (UINT64_MAX >> shift)) return false;
    *result = n << shift;
    return true;
}

static void replace_string(char **dest, const char *val)
{
    g_free(*dest);
    *dest = g_strdup(val);
}

static const struct { const char *key; bool *value; } global_flags[] = {
    { "dedup", &dedup_enabled }, { "entropy", &opt_entropy }, { "sha256", &opt_sha256 },
    { "fsync_every", &opt_fsync_every }, { "async_write", &opt_async_write },
    { "peb_walk", &peb_cfg.enabled }, { "crypto", &crypto_enabled },
    { "crypto_compact", &crypto_compact }
};

static const struct { const char *key; uint64_t *value; } offsets[] = {
    { "teb_peb_off", &peb_cfg.teb_peb_off }, { "peb_ldr_off", &peb_cfg.peb_ldr_off },
    { "ldr_list_off", &peb_cfg.ldr_list_off }, { "ldr_base_off", &peb_cfg.ldr_base_off },
    { "ldr_size_off", &peb_cfg.ldr_size_off }, { "ldr_name_off", &peb_cfg.ldr_name_off },
    { "teb_client_id_off", &peb_cfg.teb_client_id_off }, { "peb_image_off", &peb_cfg.peb_image_off }
};

static bool global_key(const char *key)
{
    static const char *const other[] = {
        "out", "dumpdir", "sock", "control", "report", "report_bytes",
        "guest_bits", "peb_ttl", "queue_bytes", "dedup_entries",
        "crypto_limit", "crypto_min", "crypto_module", "crypto_process",
        "history_bytes", "write_retries", "retry_ms", "zstd_level", NULL
    };
    for (size_t i = 0; i < G_N_ELEMENTS(global_flags); i++)
        if (!strcmp(key, global_flags[i].key)) return true;
    for (size_t i = 0; i < G_N_ELEMENTS(offsets); i++)
        if (!strcmp(key, offsets[i].key)) return true;
    return g_strv_contains(other, key);
}

/* Both formats feed the same validation, expression compiler and defaults.
 * An INI section always contributes exactly one named anchor. */
static bool load_config_file(const char *path, GPtrArray *options)
{
    g_autoptr(GKeyFile) file = g_key_file_new();
    g_autoptr(GError) error = NULL;
    if (!g_key_file_load_from_file(file, path, G_KEY_FILE_NONE, &error)) {
        fprintf(stderr, "[anchor] Cannot load config %s: %s\n", path, error->message);
        return false;
    }
    g_auto(GStrv) groups = g_key_file_get_groups(file, NULL);
    for (size_t i = 0; groups[i]; i++) {
        const char *group = groups[i];
        bool global = !strcmp(group, "global");
        if (!global) {
            if (!g_str_has_prefix(group, "anchor.") || !valid_identifier(group + 7)) {
                fprintf(stderr, "[anchor] %s: expected [global] or [anchor.NAME], got [%s]\n", path, group);
                return false;
            }
            g_ptr_array_add(options, g_strdup("anchor=new"));
            g_ptr_array_add(options, g_strdup_printf("name=%s", group + 7));
        }
        g_auto(GStrv) keys = g_key_file_get_keys(file, group, NULL, NULL);
        g_autoptr(GHashTable) used = g_hash_table_new(g_str_hash, g_str_equal);
        unsigned triggers = 0;
        for (size_t j = 0; keys && keys[j]; j++) {
            const char *key = keys[j];
            if (!strcmp(key, "anchor") || !strcmp(key, "name") || !strcmp(key, "config") ||
                global_key(key) != global || !g_hash_table_add(used, keys[j])) {
                fprintf(stderr, "[anchor] %s: misplaced or repeated key [%s] %s\n", path, group, key);
                return false;
            }
            if (!strcmp(key, "sig") || !strcmp(key, "va") || !strcmp(key, "rva")) triggers++;
            g_autofree char *value = g_key_file_get_value(file, group, key, &error);
            if (!value) {
                fprintf(stderr, "[anchor] %s: %s\n", path, error->message);
                return false;
            }
            g_ptr_array_add(options, g_strdup_printf("%s=%s", key, g_strstrip(value)));
        }
        if (!global && triggers != 1) {
            fprintf(stderr, "[anchor] %s: [%s] needs exactly one of sig, va, rva\n", path, group);
            return false;
        }
    }
    return true;
}

static bool parse_global(const char *key, const char *val)
{
    for (size_t i = 0; i < G_N_ELEMENTS(global_flags); i++)
        if (!strcmp(key, global_flags[i].key)) return parse_bool_opt(val, global_flags[i].value);
    for (size_t i = 0; i < G_N_ELEMENTS(offsets); i++) {
        if (!strcmp(key, offsets[i].key))
            return parse_u64_opt(val, offsets[i].value) && *offsets[i].value <= UINT32_MAX;
    }
    if (!strcmp(key, "dumpdir")) replace_string(&dump_dir, val);
    else if (!strcmp(key, "out")) replace_string(&log_path, val);
    else if (!strcmp(key, "report")) replace_string(&report_path, val);
    else if (!strcmp(key, "report_bytes")) return parse_size(val, &report_bytes);
    else if (!strcmp(key, "sock") || !strcmp(key, "control")) {
        bool control = !strcmp(key, "control");
        if (control && !*val) return false;
        g_autofree char *path = control ? g_canonicalize_filename(val, NULL) : g_strdup(val);
        if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
            fprintf(stderr, "[anchor] %s path too long\n", key);
            return false;
        }
        replace_string(control ? &control_path : &notify_sock_path, path);
    } else if (!strcmp(key, "guest_bits")) {
        return true; /* already applied before any explicit offsets */
    } else if (!strcmp(key, "peb_ttl")) {
        double seconds;
        if (!parse_double_opt(val, &seconds) || seconds * 1e6 >= 0x1p63) return false;
        peb_cfg.ttl_us = (gint64)(seconds * 1e6);
    } else if (!strcmp(key, "crypto_limit")) {
        return parse_u64_opt(val, &crypto_limit) && crypto_limit && crypto_limit <= 65536;
    } else if (!strcmp(key, "crypto_min")) {
        for (size_t i = 0; i < G_N_ELEMENTS(crypto_levels); i++) {
            if (!strcmp(val, crypto_levels[i])) { crypto_minimum = (CryptoLevel)i; return true; }
        }
        return false;
    } else if (!strcmp(key, "crypto_module") || !strcmp(key, "crypto_process")) {
        if (!*val || !g_utf8_validate(val, -1, NULL)) return false;
        char **filter = !strcmp(key, "crypto_module") ? &crypto_module : &crypto_process;
        g_free(*filter);
        *filter = g_utf8_casefold(val, -1);
    } else if (!strcmp(key, "dedup_entries")) {
        return parse_u64_opt(val, &dedup_limit);
    } else if (!strcmp(key, "queue_bytes")) {
        return parse_size(val, &queue_bytes_limit);
    } else if (!strcmp(key, "history_bytes")) {
        return parse_size(val, &history_limit);
    } else if (!strcmp(key, "write_retries")) {
        return parse_u64_opt(val, &write_retries) && write_retries <= MAX_WRITE_RETRIES;
    } else if (!strcmp(key, "retry_ms")) {
        return parse_u64_opt(val, &retry_ms) && retry_ms <= 60000;
    } else if (!strcmp(key, "zstd_level")) {
        uint64_t level;
        if (!parse_u64_opt(val, &level) || !level || level > 19) return false;
#ifdef ANCHOR_WITH_ZSTD
        zstd_level = (int)level;
#else
        fprintf(stderr, "[anchor] zstd_level requires a build with libzstd\n");
        return false;
#endif
    } else return false;
    return true;
}

static bool parse_register_list(AnchorConfig *ac, const char *val)
{
    g_clear_pointer(&ac->selected_regs, g_strfreev);
    if (parse_bool_opt(val, &ac->dump_regs)) return true;
    g_autofree char *low = g_ascii_strdown(val, -1);
    g_auto(GStrv) regs = g_strsplit_set(low, ":|;,", -1);
    if (!regs[0]) return false;
    for (size_t i = 0; regs[i]; i++) {
        g_strstrip(regs[i]);
        if (!is_known_x86_reg_name(regs[i])) return false;
        for (size_t j = 0; j < i; j++)
            if (!strcmp(regs[i], regs[j])) return false;
    }
    ac->selected_regs = g_steal_pointer(&regs);
    ac->dump_regs = true;
    return true;
}

static bool parse_named_value(AnchorConfig *ac, const char *key, const char *val)
{
    const char *name = strchr(key, '.') + 1;
    if (!valid_identifier(name)) return false;
    GPtrArray **items = g_str_has_prefix(key, "save.") ? &ac->saves : &ac->values;
    if (!*items) *items = g_ptr_array_new_with_free_func(free_named_value);
    if ((*items)->len >= MAX_VALUES) return false;
    for (guint i = 0; i < (*items)->len; i++) {
        const NamedValue *existing = g_ptr_array_index(*items, i);
        if (!strcmp(existing->name, name)) return false;
    }
    Expr *expr = NULL;
    if (!compile_expr(ac->id, key, val, &expr)) return false;
    NamedValue *v = g_new(NamedValue, 1);
    *v = (NamedValue){ g_strdup(name), expr };
    g_ptr_array_add(*items, v);
    return true;
}

static bool parse_named_dump(AnchorConfig *ac, const char *key, const char *val)
{
    const char *name = key + strlen("dump.");
    if (!valid_identifier(name)) return false;
    if (!ac->dumps) ac->dumps = g_ptr_array_new_with_free_func(free_stream);
    if (ac->dumps->len >= MAX_NAMED_DUMPS) return false;
    for (guint i = 0; i < ac->dumps->len; i++) {
        DumpStream *existing = g_ptr_array_index(ac->dumps, i);
        if (!strcmp(existing->name, name)) return false;
    }
    g_auto(GStrv) fields = g_strsplit(val, ":", 3);
    if (!fields[0] || !fields[1] || fields[2]) return false;
    DumpStream *d = g_new0(DumpStream, 1);
    d->name = g_strdup(name);
    d->pe = !strcmp(g_strstrip(fields[1]), "pe");
    if (!compile_expr(ac->id, key, fields[0], &d->address) ||
        (!d->pe && !compile_expr(ac->id, key, fields[1], &d->length))) {
        free_stream(d);
        return false;
    }
    g_ptr_array_add(ac->dumps, d);
    return true;
}

static bool parse_anchor_option(AnchorConfig *ac, const char *key, const char *val)
{
    if (!strcmp(key, "sig") || !strcmp(key, "expect")) {
        if (ac->use_sig || ac->expect ||
            !parse_sig_hex(val, ac->sig, ac->mask, &ac->sig_len)) return false;
        ac->use_sig = !strcmp(key, "sig");
        ac->expect = !ac->use_sig;
    } else if (!strcmp(key, "cross_tb")) {
        return parse_bool_opt(val, &ac->cross_tb);
    } else if (!strcmp(key, "va")) {
        ac->use_va = true;
        return parse_u64_opt(val, &ac->target_va);
    } else if (!strcmp(key, "rva")) {
        ac->use_rva = true;
        return parse_u64_opt(val, &ac->target_rva) && ac->target_rva <= UINT32_MAX;
    } else if (!strcmp(key, "name")) {
        if (!valid_identifier(val) || !strcmp(val, "all")) return false;
        replace_string(&ac->name, val);
    } else if (!strcmp(key, "module") || !strcmp(key, "process")) {
        if (!*val || !g_utf8_validate(val, -1, NULL)) return false;
        char **filter = !strcmp(key, "module") ? &ac->module : &ac->process;
        g_free(*filter);
        *filter = g_utf8_casefold(val, -1);
    } else if (!strcmp(key, "pid") || !strcmp(key, "tid")) {
        uint64_t *id = !strcmp(key, "pid") ? &ac->pid : &ac->tid;
        return parse_u64_opt(val, id) && *id && *id <= UINT32_MAX;
    } else if (!strcmp(key, "user_only")) return parse_bool_opt(val, &ac->user_only);
    else if (!strcmp(key, "enabled")) return parse_bool_opt(val, &ac->enabled);
    else if (!strcmp(key, "mode")) {
        if (!strcmp(val, "pe")) ac->mode = MODE_PE;
        else if (!strcmp(val, "raw")) ac->mode = MODE_RAW;
        else return false;
    } else if (!strcmp(key, "dumpva")) replace_string(&ac->dumpva_expr, val);
    else if (!strcmp(key, "dumplen")) replace_string(&ac->dumplen_expr, val);
    else if (!strcmp(key, "cond")) replace_string(&ac->cond_expr, val);
    else if (!strcmp(key, "regs")) return parse_register_list(ac, val);
    else if (g_str_has_prefix(key, "value.") || g_str_has_prefix(key, "save."))
        return parse_named_value(ac, key, val);
    else if (!strcmp(key, "enable")) {
        if (!valid_identifier(val) || ac->enable_name) return false;
        ac->enable_name = g_strdup(val);
    } else if (!strcmp(key, "onchange")) {
        return !ac->onchange && compile_expr(ac->id, key, val, &ac->onchange);
    } else if (g_str_has_prefix(key, "dump.")) return parse_named_dump(ac, key, val);
    else if (!strcmp(key, "watch"))
        return !ac->watch && compile_expr(ac->id, key, val, &ac->watch);
    else if (!strcmp(key, "watchlen"))
        return !ac->watchlen && compile_expr(ac->id, key, val, &ac->watchlen);
    else if (!strcmp(key, "watch_shadow")) {
        ac->watch_options = true;
        return parse_size(val, &ac->watch_shadow) && ac->watch_shadow <= MAX_PE_IMAGE_SIZE;
    } else if (!strcmp(key, "watch_count")) {
        ac->watch_options = true;
        return parse_u64_opt(val, &ac->watch_count);
    } else if (!strcmp(key, "watch_scope")) {
        ac->watch_options = true;
        if (strcmp(val, "process") && strcmp(val, "thread")) return false;
        ac->watch_thread = !strcmp(val, "thread");
    } else if (!strcmp(key, "watchmode")) {
        if (!strcmp(val, "read")) ac->watchmode = QEMU_PLUGIN_MEM_R;
        else if (!strcmp(val, "write")) ac->watchmode = QEMU_PLUGIN_MEM_W;
        else if (!strcmp(val, "rw")) ac->watchmode = QEMU_PLUGIN_MEM_RW;
        else return false;
    } else if (!strcmp(key, "page_map")) return parse_bool_opt(val, &ac->page_map);
    else if (!strcmp(key, "full_every")) return parse_u64_opt(val, &ac->full_every);
    else if (!strcmp(key, "history") || !strcmp(key, "history_after") || !strcmp(key, "callstack")) {
        uint64_t n;
        bool stack = !strcmp(key, "callstack");
        if (!parse_u64_opt(val, &n) || n > (stack ? MAX_FRAMES : MAX_TB_HISTORY)) return false;
        if (stack) ac->callstack = (unsigned)n;
        else if (!strcmp(key, "history")) ac->history = (unsigned)n;
        else ac->history_after = (unsigned)n;
    } else if (!strcmp(key, "stack")) {
        uint64_t bytes;
        if (!parse_size(val, &bytes) || bytes > MAX_STACK_BYTES) return false;
        ac->stack_bytes = (size_t)bytes;
    } else if (!strcmp(key, "once")) {
        bool once;
        if (!parse_bool_opt(val, &once)) return false;
        ac->max_count = once ? 1 : 0;
    } else if (!strcmp(key, "count")) return parse_u64_opt(val, &ac->max_count);
    else if (!strcmp(key, "every")) return parse_u64_opt(val, &ac->every_n) && ac->every_n;
    else if (!strcmp(key, "every_per_vcpu")) return parse_bool_opt(val, &ac->every_per_vcpu);
    else if (!strcmp(key, "after")) return parse_double_opt(val, &ac->after_sec);
    else if (!strcmp(key, "pause")) return parse_bool_opt(val, &ac->pause_on_hit);
    else if (!strcmp(key, "exit")) {
        if (!parse_bool_opt(val, &ac->exit_on_hit)) return false;
        if (ac->exit_on_hit)
            fprintf(stderr, "[anchor] warn: exit=1 cuts drcov/cflow/uftrace output, try pause=1\n");
    } else if (!strcmp(key, "diff")) {
        bool on;
        if (!strcmp(val, "pages")) ac->diff = DIFF_PAGES;
        else if (!strcmp(val, "ranges")) ac->diff = DIFF_RANGES;
        else if (parse_bool_opt(val, &on)) ac->diff = on ? DIFF_RANGES : DIFF_OFF;
        else return false;
    } else if (!strcmp(key, "holes")) {
        if (!strcmp(val, "zero")) ac->holes = HOLES_ZERO;
        else if (!strcmp(val, "trim")) ac->holes = HOLES_TRIM;
        else if (!strcmp(val, "legacy")) ac->holes = HOLES_LEGACY;
        else return false;
    } else if (!strcmp(key, "compress") || !strcmp(key, "compression")) {
        if (!strcmp(val, "zstd")) ac->compress = true;
        else if (!strcmp(val, "none")) ac->compress = false;
        else if (!parse_bool_opt(val, &ac->compress)) return false;
#ifndef ANCHOR_WITH_ZSTD
        if (ac->compress) {
            fprintf(stderr, "[anchor] zstd support requires a build with ANCHOR_WITH_ZSTD and libzstd\n");
            return false;
        }
#endif
    } else return false;
    return true;
}

static bool validate_anchor(AnchorConfig *ac)
{
    int id = ac->id;
    if (!ac->use_sig && !ac->use_va && !ac->use_rva) {
        fprintf(stderr, "[anchor] Anchor #%d has no trigger (sig=, va= or module= with rva=)\n", id);
        return false;
    }
    if (ac->use_rva && !ac->module) {
        fprintf(stderr, "[anchor] Anchor #%d: rva= requires module=\n", id);
        return false;
    }
    for (int i = 0; i < id; i++) {
        if (ac->name && !g_strcmp0(anchors[i].name, ac->name)) {
            fprintf(stderr, "[anchor] Duplicate anchor name: %s\n", ac->name);
            return false;
        }
    }
    if (ac->dumpva_expr && !ac->dumplen_expr && ac->mode != MODE_PE) {
        fprintf(stderr, "[anchor] Anchor #%d requires dumplen= or mode=pe with dumpva=\n", id);
        return false;
    }
    if (!!ac->watch != !!ac->watchlen || (!ac->watch && (ac->watchmode || ac->watch_options)) ||
        (ac->watchlen && ac->watchlen->op == EX_LITERAL && !ac->watchlen->value)) {
        fprintf(stderr, "[anchor] Anchor #%d: watch and nonzero watchlen must be used together\n", id);
        return false;
    }
    if (ac->full_every && ac->diff != DIFF_PAGES) {
        fprintf(stderr, "[anchor] Anchor #%d: full_every requires diff=pages\n", id);
        return false;
    }
    if (!ac->dumpva_expr && (ac->dumplen_expr || ac->mode == MODE_PE ||
        ((ac->diff || ac->compress || ac->page_map) && !ac->dumps))) {
        fprintf(stderr, "[anchor] Anchor #%d specifies dump options without dumpva=\n", id);
        return false;
    }
    if (ac->mode == MODE_PE && ac->dumplen_expr)
        fprintf(stderr, "[anchor] warn: anchor #%d mode=pe uses SizeOfImage, ignoring dumplen=\n", id);
    if (!compile_expr(id, "dumpva", ac->dumpva_expr, &ac->dumpva) ||
        !compile_expr(id, "dumplen", ac->dumplen_expr, &ac->dumplen) ||
        !compile_expr(id, "cond", ac->cond_expr, &ac->condition)) return false;
    ac->primary.address = ac->dumpva;
    ac->primary.length = ac->dumplen;
    ac->primary.pe = ac->mode == MODE_PE;
    ac->checks_modules = ac->module || ac->process || needs_guest_context(ac->condition) ||
                         needs_guest_context(ac->onchange);
    ac->needs_context = ac->pid || ac->tid || ac->checks_modules;
    if (!peb_cfg.enabled) {
        bool flow_peb = needs_guest_context(ac->onchange) || needs_guest_context(ac->watch) ||
                        needs_guest_context(ac->watchlen);
        for (guint j = 0; ac->saves && j < ac->saves->len; j++) {
            NamedValue *v = g_ptr_array_index(ac->saves, j);
            flow_peb |= needs_guest_context(v->expr);
        }
        bool needs_peb = flow_peb || ac->needs_context || needs_guest_context(ac->dumpva) ||
                         needs_guest_context(ac->dumplen);
        for (guint i = 0; ac->values && i < ac->values->len; i++) {
            NamedValue *v = g_ptr_array_index(ac->values, i);
            needs_peb |= needs_guest_context(v->expr);
        }
        for (guint i = 0; ac->dumps && i < ac->dumps->len; i++) {
            DumpStream *d = g_ptr_array_index(ac->dumps, i);
            needs_peb |= needs_guest_context(d->address) || needs_guest_context(d->length);
        }
        if (needs_peb) {
            fprintf(stderr, "[anchor] Anchor #%d requires Windows context, incompatible with peb_walk=0\n", id);
            return false;
        }
    }
    return true;
}

/* Link references once at load time. The event path only indexes a frame. */
static bool bind_saved(const AnchorConfig *ac, Expr *expr)
{
    if (!expr) return true;
    if (expr->op != EX_SAVED) return bind_saved(ac, expr->left) && bind_saved(ac, expr->right);
    GPtrArray *saves = ac->source ? ac->source->saves : NULL;
    for (guint j = 0; saves && j < saves->len; j++) {
        NamedValue *v = g_ptr_array_index(saves, j);
        if (!strcmp(v->name, expr->reg)) {
            expr->value = j;
            return true;
        }
    }
    fprintf(stderr, "[anchor] Anchor #%d: no matching save.%s for $%s\n", ac->id, expr->reg, expr->reg);
    return false;
}

static bool link_anchors(void)
{
    for (int i = 0; i < num_anchors; i++) {
        AnchorConfig *a = &anchors[i];
        if (!a->enable_name) {
            if (!a->saves) continue;
            fprintf(stderr, "[anchor] Anchor #%d: save.NAME needs enable=NAME\n", i);
            return false;
        }
        for (int j = 0; j < num_anchors; j++) {
            if (g_strcmp0(anchors[j].name, a->enable_name)) continue;
            if (anchors[j].source) {
                fprintf(stderr, "[anchor] More than one source for %s\n", a->enable_name);
                return false;
            }
            a->target = &anchors[j];
            anchors[j].source = a;
            linked_targets |= UINT32_C(1) << j;
            break;
        }
        if (!a->target) {
            fprintf(stderr, "[anchor] Anchor #%d: unknown target %s\n", i, a->enable_name);
            return false;
        }
    }
    for (int i = 0; i < num_anchors; i++) {
        AnchorConfig *a = &anchors[i];
        unsigned count = 0;
        for (AnchorConfig *t = a; t; t = t->target) {
            if (++count > (unsigned)num_anchors) {
                fprintf(stderr, "[anchor] Cyclic enable= chain from #%d\n", i);
                return false;
            }
        }
        if (!bind_saved(a, a->condition) || !bind_saved(a, a->onchange) ||
            !bind_saved(a, a->watch) || !bind_saved(a, a->watchlen) ||
            !bind_saved(a, a->dumpva) || !bind_saved(a, a->dumplen)) return false;
        GPtrArray *lists[] = { a->values, a->saves };
        for (size_t n = 0; n < G_N_ELEMENTS(lists); n++) {
            for (guint j = 0; lists[n] && j < lists[n]->len; j++) {
                NamedValue *v = g_ptr_array_index(lists[n], j);
                if (!bind_saved(a, v->expr)) return false;
            }
        }
        for (guint j = 0; a->dumps && j < a->dumps->len; j++) {
            DumpStream *d = g_ptr_array_index(a->dumps, j);
            if (!bind_saved(a, d->address) || !bind_saved(a, d->length)) return false;
        }
        if (a->target || a->source || a->onchange) a->needs_context = true;
    }
    return true;
}

static bool same_output(const char *left, const char *right)
{
    if (!left || !right) return false;
    struct stat a, b;
    if (!stat(left, &a) && !stat(right, &b))
        return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    g_autofree char *x = g_canonicalize_filename(left, NULL);
    g_autofree char *y = g_canonicalize_filename(right, NULL);
    return !strcmp(x, y);
}

static bool check_report(int argc, char **argv)
{
    struct stat info;
    if (!*report_path || (!lstat(report_path, &info) && !S_ISREG(info.st_mode)) ||
        same_output(report_path, log_path) || same_output(report_path, control_path) ||
        same_output(report_path, notify_sock_path) || same_output(report_path, dump_dir)) {
        fprintf(stderr, "[anchor] report= needs a separate regular file\n");
        return false;
    }
    for (int i = 0; i < argc; i++) {
        if (g_str_has_prefix(argv[i], "config=") && same_output(report_path, argv[i] + 7)) {
            fprintf(stderr, "[anchor] Refusing to overwrite config file %s with report=\n", report_path);
            return false;
        }
    }
    return true;
}

static int parse_options(int argc, char **argv, bool check_only)
{
    g_autoptr(GPtrArray) opts = g_ptr_array_new_with_free_func(g_free);
    for (int i = 0; i < argc; i++) {
        if (g_str_has_prefix(argv[i], "config=")) {
            if (!load_config_file(argv[i] + 7, opts)) return -1;
        } else {
            g_ptr_array_add(opts, g_strdup(argv[i]));
        }
    }
    for (guint i = 0; i < opts->len; i++) {
        const char *opt = g_ptr_array_index(opts, i);
        if (!g_str_has_prefix(opt, "guest_bits=")) continue;
        uint64_t bits;
        if (!parse_u64_opt(opt + 11, &bits) || (bits != 32 && bits != 64)) {
            fprintf(stderr, "[anchor] guest_bits must be 32 or 64, got %s\n", opt + 11);
            return -1;
        }
        apply_guest_bits_preset((int)bits);
    }
    for (guint i = 0; i < opts->len; i++) {
        char *key = g_ptr_array_index(opts, i);
        char *eq = strchr(key, '=');
        if (!eq) {
            fprintf(stderr, "[anchor] Invalid option without '=': %s\n", key);
            return -1;
        }
        *eq = '\0';
        const char *val = eq + 1;
        if (!strcmp(key, "anchor")) {
            if (strcmp(val, "new")) {
                fprintf(stderr, "[anchor] Expected anchor=new, got anchor=%s\n", val);
                return -1;
            }
            if (num_anchors == 1 && !anchors[0].use_sig && !anchors[0].use_va &&
                !anchors[0].use_rva && !anchors[0].dumpva_expr && !anchors[0].cond_expr) continue;
            if (!alloc_new_anchor()) {
                fprintf(stderr, "[anchor] Exceeded MAX_ANCHORS (%d)\n", MAX_ANCHORS);
                return -1;
            }
        } else if (global_key(key)) {
            if (!parse_global(key, val)) {
                fprintf(stderr, "[anchor] Invalid option %s=%s\n", key, val);
                return -1;
            }
        } else {
            bool trigger = !strcmp(key, "va") || !strcmp(key, "sig") || !strcmp(key, "rva");
            AnchorConfig *ac = current_or_new_anchor(trigger);
            if (!ac) {
                fprintf(stderr, "[anchor] Exceeded MAX_ANCHORS (%d)\n", MAX_ANCHORS);
                return -1;
            }
            if (!parse_anchor_option(ac, key, val)) {
                fprintf(stderr, "[anchor] Anchor #%d: invalid or unknown option %s=%s\n", ac->id, key, val);
                return -1;
            }
        }
    }
    if (crypto_enabled && !peb_cfg.enabled && (crypto_module || crypto_process)) {
        fprintf(stderr, "[anchor] crypto_module and crypto_process require peb_walk=1\n");
        return -1;
    }
    if (!num_anchors && !crypto_enabled) {
        fprintf(stderr, "[anchor] No anchors configured (specify sig=, va=, module= with rva= or crypto=1)\n");
        return -1;
    }
    for (int i = 0; i < num_anchors; i++)
        if (!validate_anchor(&anchors[i])) return -1;
    if (!link_anchors()) return -1;
    if (log_path) {
        struct stat out, config;
        if (!stat(log_path, &out)) {
            for (int i = 0; i < argc; i++) {
                if (g_str_has_prefix(argv[i], "config=") && !stat(argv[i] + 7, &config) &&
                    config.st_dev == out.st_dev && config.st_ino == out.st_ino) {
                    fprintf(stderr, "[anchor] Refusing to overwrite config file %s with out=\n", log_path);
                    return -1;
                }
            }
        }
    }
    if (control_path) {
        g_autofree char *sock = notify_sock_path ? g_canonicalize_filename(notify_sock_path, NULL) : NULL;
        g_autofree char *out = log_path ? g_canonicalize_filename(log_path, NULL) : NULL;
        if (!g_strcmp0(control_path, sock) || !g_strcmp0(control_path, out)) {
            fprintf(stderr, "[anchor] control= needs a separate path from sock= and out=\n");
            return -1;
        }
    }
    if ((log_path && !*log_path) || (dump_dir && !*dump_dir)) {
        fprintf(stderr, "[anchor] Empty output path\n");
        return -1;
    }
    if (report_path) {
        if (!check_report(argc, argv)) return -1;
        opt_sha256 = opt_entropy = true;
    }
    if (check_only) return 0;
    if (!bind_control()) return -1;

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
        log_fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (log_fd < 0) {
            fprintf(stderr, "[anchor] Cannot open log file %s: %s\n", log_path, strerror(errno));
            return -1;
        }
    }

    if (report_path && (!check_report(argc, argv) || !open_report())) {
        if (log_fd >= 0) { close(log_fd); log_fd = -1; }
        return -1;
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
        guest_max_addr = UINT32_MAX;
        apply_guest_bits_preset(32);
    } else if (strcmp(info->target_name, "x86_64")) {
        fprintf(stderr, "[anchor] Unsupported target: %s\n", info->target_name);
        return -1;
    }
    if (parse_options(argc, argv, false) != 0) {
        stop_control();
        free_config();
        return -1;
    }
    host_pid = getpid();
    if (!system_emulation) {
        int error = pthread_atfork(before_user_fork, after_user_fork_parent, after_user_fork_child);
        if (error) {
            fprintf(stderr, "[anchor] Cannot register fork handlers: %s\n", g_strerror(error));
            stop_control();
            if (log_fd >= 0) close(log_fd);
            free_config();
            return -1;
        }
    }
    start_us = g_get_monotonic_time();
    callsite_pool = g_hash_table_new_full(callsite_hash, same_callsite, NULL, free_callsite_data);
    if (crypto_enabled) {
        if (!system_emulation) {
#ifdef ANCHOR_WITH_CAPSTONE
            load_decoder();
#endif
            crypto_slots = qemu_plugin_scoreboard_new(sizeof(uint64_t) * (CRYPTO_SLOTS + 1));
            qemu_plugin_register_vcpu_syscall_ret_cb(id, crypto_syscall_return, NULL);
        }
        if (crypto_limit >= 3 && (system_emulation || !peb_cfg.enabled)) {
            crypto_batches = g_new0(CryptoReceipt, CRYPTO_RECEIPTS);
            if (system_emulation) crypto_gate = qemu_plugin_scoreboard_new(sizeof(uint64_t));
            else qemu_plugin_register_vcpu_discon_cb(id, QEMU_PLUGIN_DISCON_ALL, crypto_discon, NULL);
        }
        crypto_sites = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, crypto_site_free);
        crypto_seen = g_hash_table_new_full(crypto_key_hash, crypto_key_equal, crypto_key_free, NULL);
    }
    bool needs_writer = false;
    for (int index = 0; index < num_anchors; index++) {
        AnchorConfig *anchor = &anchors[index];
        index_anchor(anchor);
        if (dedup_enabled && anchor->max_count != 1) {
            for (guint n = 0; n <= (anchor->dumps ? anchor->dumps->len : 0); n++) {
                DumpStream *d = n ? g_ptr_array_index(anchor->dumps, n - 1) : &anchor->primary;
                if (d->address) d->seen = g_hash_table_new_full(dump_key_hash, same_dump_key,
                                                               NULL, free_stored_dump);
            }
        }
        if ((anchor->dumpva || anchor->dumps) && !anchor->pause_on_hit && !anchor->exit_on_hit)
            needs_writer = true;
    }
    if (trace_size) {
        trace_rings = g_ptr_array_new_with_free_func(g_free);
        trace_slots = qemu_plugin_scoreboard_new(sizeof(TraceSlot));
    }
    if (trace_slots || thread_state || (crypto_slots && crypto_batches))
        qemu_plugin_register_vcpu_exit_cb(id, vcpu_exit_cb, NULL);
    if (opt_async_write && needs_writer && !opt_fsync_every && queue_bytes_limit) {
        g_atomic_int_set(&writer_running, 1);
        writer_thread = g_thread_new("anchor-writer", writer_thread_func, NULL);
    }

    g_autoptr(GString) start_msg = g_string_sized_new(320);
    g_string_printf(start_msg,
        "{\"ts\":%lld,\"pid\":%d,\"event\":\"plugin_start\",\"status\":\"running\","
        "\"schema_version\":2,\"async_write\":%s,\"writer_active\":%s,\"entropy\":%s,\"sha256\":%s",
        (long long)g_get_real_time(), (int)getpid(),
        opt_async_write ? "true" : "false",
        g_atomic_int_get(&writer_running) ? "true" : "false",
        opt_entropy ? "true" : "false",
        opt_sha256 ? "true" : "false");
    if (crypto_enabled) {
        g_string_append_printf(start_msg, ",\"crypto\":true,\"crypto_min\":\"%s\",\"crypto_limit\":%llu,"
                               "\"crypto_compact\":%s", crypto_levels[crypto_minimum],
                               (unsigned long long)crypto_limit, crypto_compact ? "true" : "false");
        if (crypto_module) json_string(start_msg, "crypto_module", crypto_module);
        if (crypto_process) json_string(start_msg, "crypto_process", crypto_process);
    }
    g_string_append_c(start_msg, '}');
    log_json_line(start_msg->str);
    if (control_path) control_thread = g_thread_new("anchor-control", control_main, NULL);

    qemu_plugin_register_vcpu_init_cb(id, vcpu_init_cb, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans_cb, NULL);
    qemu_plugin_register_flush_cb(id, flush_callsites, NULL);
    qemu_plugin_register_atexit_cb(id, plugin_atexit_cb, NULL);

    return 0;
}

#ifdef ANCHOR_CHECK
/* Same parser as the plugin. Never create output files, directories or sockets. */
int main(int argc, char **argv)
{
    if (argc < 2 || !strcmp(argv[1], "--help")) {
        fprintf(stderr, "Usage: anchor-check FILE.ini [key=value ...]\n"
                        "       anchor-check key=value [key=value ...]\n");
        return argc < 2 ? 2 : 0;
    }
    g_autofree char *config = NULL;
    if (!strchr(argv[1], '=')) {
        config = g_strconcat("config=", argv[1], NULL);
        argv[1] = config;
    }
    bool ok = parse_options(argc - 1, argv + 1, true) == 0;
    if (ok) {
        printf("[anchor] OK: anchors=%d guest_bits=%d", num_anchors, peb_cfg.guest_bits);
        if (crypto_enabled) printf(" crypto=1 crypto_min=%s crypto_limit=%llu crypto_compact=%d",
                                   crypto_levels[crypto_minimum], (unsigned long long)crypto_limit,
                                   (int)crypto_compact);
        putchar('\n');
    }
    free_config();
    return ok ? 0 : 1;
}
#endif

/* An HTML5 document with optional end tags stays readable after exit=1
 * and across linux-user fork(). No guest-controlled text is executable. */
static const char *const report_template[] = {
    "<!doctype html>\n"
    "<html lang=\"ru\"><head>\n"
    "<meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n"
    "<title>Anchor · Отчёт QEMU</title>\n"
    "<style>\n"
    ":root{color-scheme:dark;--bg:#0b131e;--pane:#101d2a;--box:#152635;--line:#25394b;--fg:#e0eaf4;\n"
    " --dim:#9bb2c6;--mint:#69e1bc;--blue:#8ebdf5;--amber:#f6bf7d;--red:#ff9b94;--mono:ui-monospace,\"DejaVu Sans Mono\",monospace}\n"
    "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}\n"
    "header,.row,.tools,.tabs,.bar,footer{display:flex;align-items:center;gap:12px;flex-wrap:wrap}\n"
    "header{height:74px;padding:0 28px;background:#0d1925;border-bottom:1px solid var(--line);gap:16px}\n"
    "strong{font-weight:650}h1{font:700 22px var(--mono);letter-spacing:-.7px;margin:0}h2{font:600 23px/1.4 var(--mono);margin:0;overflow-wrap:anywhere}\n"
    "h3,.label{font:600 11px/1.5 system-ui,sans-serif;text-transform:uppercase;letter-spacing:1.35px;color:var(--dim);margin:0}\n"
    "header .label{border-left:1px solid #35485a;padding-left:17px}small,.dim,footer{color:var(--dim);font-size:12px}\n"
    ".push{margin-left:auto}.mint{color:var(--mint)}.blue{color:var(--blue)}.warn{color:var(--amber)}.err{color:var(--red)}\n"
    "code,pre,.mono,input#offset{font:13px/1.65 var(--mono);font-variant-numeric:tabular-nums}pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}\n"
    "button,select,input,.button{font:inherit;color:var(--fg);background:var(--box);border:1px solid #31495c;\n"
    " border-radius:7px;max-width:100%;padding:7px 11px;line-height:20px;min-width:0}\n"
    "button,.button,select{cursor:pointer}button:enabled:hover,.button:hover,select:hover{background:#20384a;border-color:#4b6b81}\n"
    "button:disabled{opacity:.42;cursor:default}input:focus,button:focus-visible,select:focus,.button:focus-within{outline:2px solid var(--mint);outline-offset:1px}\n"
    ".primary{color:#082b26;background:var(--mint);border-color:var(--mint);font-weight:650}.primary:enabled:hover,.primary:hover{background:#9befd3}\n"
    "[hidden]{display:none!important}.file{position:absolute;height:1px;width:1px;opacity:0}\n"
    "#notice{background:#332923;color:#ffcc91;padding:10px 24px;overflow-wrap:anywhere}\n"
    "#compare{background:#152a36;border-bottom:1px solid #294452;padding:10px 24px}\n"
    "main{display:grid;grid-template-columns:clamp(320px,26vw,410px) minmax(0,1fr);height:calc(100dvh - var(--top,74px))}\n"
    "aside{background:#0e1a27;border-right:1px solid var(--line);min-height:0;display:flex;flex-direction:column}\n"
    ".filters{display:grid;grid-template-columns:1fr 1fr;gap:9px;padding:19px;border-bottom:1px solid var(--line)}\n"
    ".filters .row,.wide{grid-column:1/-1}.filters .row{padding-bottom:4px}.filters input,.filters select{width:100%;font-size:13px}\n"
    "#list{overflow:auto;min-height:0;flex:1;scrollbar-color:#345064 transparent}\n"
    ".item{display:grid;grid-template-columns:1fr auto;width:100%;text-align:left;background:none;border:0;border-bottom:1px solid #203344;\n"
    " padding:13px 18px 13px 20px;gap:4px 8px;border-radius:0;align-items:center;font-size:13px}\n"
    ".item:hover{background:#172a38!important}.item[aria-current=true]{background:#18333d!important;box-shadow:inset 3px 0 var(--mint)}\n"
    ".item .name{display:flex;gap:8px;align-items:center;min-width:0;font:600 13px var(--mono)}\n"
    ".cut{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}.item code{color:var(--dim);font-size:12px}\n"
    ".item .n{color:var(--dim);font:12px var(--mono)}.item .addr{font:12px var(--mono);color:var(--dim)}\n"
    ".finding{--tone:var(--mint)}.finding.exact{--tone:var(--blue)}.finding.partial{--tone:var(--amber)}.finding.hint{--tone:var(--dim)}\n"
    ".finding .name,.finding .rule,.finding .grade{color:var(--tone)}\n"
    ".item .rule{font:11px/1.5 var(--mono);letter-spacing:.25px}.item .level{font-size:11px;text-align:right}\n"
    ".item.finding[aria-current=true]{box-shadow:inset 3px 0 var(--tone)}\n"
    "#signals{display:grid;grid-template-columns:1fr 1fr;gap:9px}\n",
    "#reason:not(:empty){border-left:3px solid var(--tone);background:var(--pane);padding:14px 18px;margin:6px 0 16px;border-radius:0 9px 9px 0}\n"
    "#reason p{margin:8px 0 0;max-width:83ch;overflow-wrap:anywhere}#reason .rule{font-weight:600;overflow-wrap:anywhere}\n"
    "#reason .grade{font-weight:550;font-size:13px}.op{color:#90e6ca;font-weight:600}\n"
    ".asm .turn{background:#1c302f}.asm .turn .op,.asm .rotation{color:#f5ca94}\n"
    ".asm td{padding:9px 14px}.asm .encoding{color:var(--dim);font-size:12px}.asm .rotation{font-size:12px;white-space:nowrap}\n"
    ".asm tr:hover{background:#233b4a}.asm td:first-child{white-space:nowrap}\n"
    "@media(max-width:980px){.asm .encoding{display:none}.asm td,.asm th{padding:8px}.asm td{font-size:12px}}\n"
    "@media(max-width:760px){.asm .rotation{white-space:normal}.asm td:first-child{white-space:normal}.asm td{font-size:11px}\n"
    " #signals{gap:6px}.filters:has(#signals:not([hidden])){padding:9px}.filters:has(#signals:not([hidden])) select{padding:4px 6px}}\n"
    ".dot{height:7px;width:7px;border-radius:50%;background:currentColor;flex:none}\n",
    "footer{padding:10px 18px;border-top:1px solid var(--line);gap:6px}footer button,.small{padding:3px 9px;font-size:12px}\n"
    "article{overflow:auto;padding:24px clamp(18px,2.4vw,42px) 36px;scrollbar-color:#345064 transparent}\n"
    "#focus{max-width:1240px;margin:auto}#headline{align-items:flex-start}#meta{margin:8px 0 16px;gap:7px 18px;color:var(--dim)}\n"
    "#meta span,#links,#summary,#compare,#facts{overflow-wrap:anywhere}#links:not(:empty){margin-bottom:14px}\n"
    ".badge{font:12px/1.6 var(--mono);background:#193238;color:var(--mint);padding:3px 8px;border:1px solid #295049;border-radius:5px}\n"
    ".tabs{gap:20px;border-bottom:1px solid var(--line);margin:8px 0 19px}\n"
    ".tabs button{padding:10px 0;background:none!important;border:0;border-bottom:2px solid transparent;border-radius:0;color:var(--dim)}\n"
    ".tabs button[aria-selected=true]{color:var(--mint);border-color:var(--mint)}.tabs button:hover{color:white}\n"
    ".box{border:1px solid var(--line);background:var(--pane);border-radius:11px;overflow:hidden;margin:15px 0}\n"
    ".pad{padding:18px 20px}.bar{padding:13px 16px;border-bottom:1px solid var(--line);gap:10px}\n"
    ".bar:last-child{border:0}.tools{gap:9px}.tools select{max-width:min(100%,300px)}\n"
    "#summary{padding-top:10px}.path{font:12px/1.6 var(--mono);color:var(--dim);overflow-wrap:anywhere}\n"
    ".hex-scroll{overflow:auto;padding:10px 0 14px;background:#0d1925}\n"
    ".hexgrid{width:max-content;padding:0 18px;font:13px/1.83 var(--mono)}\n"
    ".hexrow{display:flex;align-items:center}.hexrow .off{width:11ch;color:#83a3bc}\n"
    ".hexrow .byte{display:inline-block;width:3ch;text-align:center;border-radius:3px}.hexrow .byte:nth-child(9){margin-right:1ch}\n"
    ".hexrow .ascii{margin-left:3ch;white-space:pre;color:#a6c1d9}.hexrow:first-child{color:#7d9bb4;padding:2px 0 8px}\n"
    ".changed{color:#ffd69d;background:#533b28}.hole{color:#ef9c9b;background:#392933}.legend{gap:8px;font-size:12px}\n"
    "#offset{width:10ch;padding:4px 7px}.foot{padding:11px 16px;border-top:1px solid var(--line)}\n"
    "table{border-collapse:collapse;width:100%;font:13px/1.6 var(--mono);text-align:left}td,th{padding:8px 16px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}\n"
    "th{color:var(--dim);font:500 12px system-ui,sans-serif;background:#142332}tr:last-child td{border-bottom:0}\n"
    "td:first-child{color:var(--blue)}tr.mod td:last-child{color:var(--amber)}.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,270px),1fr));gap:16px}\n"
    ".cols .box{margin:0}.hint{padding:30px 20px;color:var(--dim)}.graph{flex:1;min-width:150px;height:53px;cursor:crosshair}\n"
    ".graph line{stroke:#314656}.graph polyline{fill:none;stroke:var(--mint);stroke-width:1.7;vector-effect:non-scaling-stroke}\n"
    ".graph circle{fill:var(--mint);stroke:var(--pane);stroke-width:1.5}.metrics{display:flex;align-items:center;gap:25px;padding:14px 18px}\n"
    ".metrics strong{font:600 16px/1.7 var(--mono);display:block}.metrics .label{font-size:10px;letter-spacing:1px}\n"
    "#raw{max-height:68vh;overflow:auto}#raw pre{font-size:12px}details summary{cursor:pointer;color:var(--blue)}\n"
    "#message{font-size:13px;color:var(--amber);overflow-wrap:anywhere}#status{font:12px var(--mono);color:var(--dim)}\n"
    "@media(max-width:980px){header{padding:0 16px;gap:12px}header .label{display:none}.metrics{gap:14px;flex-wrap:wrap}.tabs{gap:12px}}\n"
    "@media(max-width:760px){header{height:auto;min-height:65px;padding:12px 14px;gap:9px}header #status{width:100%;order:4}\n"
    "main{display:block;height:auto}aside{height:420px;max-height:60dvh;border-bottom:1px solid var(--line);border-right:0}\n"
    ".filters{padding:13px;gap:6px}.item{padding:10px 15px}article{padding:18px 13px}h2{font-size:19px}.tabs{font-size:13px;gap:10px}\n",
    ".metrics .graph{flex-basis:100%}.pad{padding:14px}.bar{padding:10px}.box{overflow:auto}header .button{font-size:13px}}\n"
    "</style></head>\n"
    "<body>\n"
    "<header>\n"
    "<svg width=\"33\" height=\"38\" viewBox=\"0 0 50 58\" fill=\"none\" stroke=\"#69e1bc\" stroke-width=\"3.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\">\n"
    "<circle cx=\"25\" cy=\"10\" r=\"6\"/><path d=\"M25 16v36M14 23h22M5 35q2 13 20 17 18-4 20-17M1 41l4-7 7 4m26 0 7-4 4 7\"/></svg>\n"
    "<h1>anchor</h1><span class=\"label\">QEMU · TCG</span><span class=\"push\" id=\"status\"></span>\n"
    "<label class=\"button\" title=\"Открыть другой отчёт HTML или лог JSONL\">Сравнить запуски<input class=\"file\" id=\"compareFile\" type=\"file\" accept=\".html,.htm,.jsonl,.ndjson\"></label>\n"
    "</header>\n"
    "<div id=\"compare\" class=\"row\" hidden><span id=\"comparison\"></span><button class=\"small push\" id=\"swap\">Поменять местами</button><button class=\"small\" id=\"removeCompare\">Закрыть</button></div>\n"
    "<div id=\"notice\" role=\"alert\" hidden></div>\n"
    "<main>\n"
    "<aside>\n"
    "<div class=\"filters\">\n"
    "<div class=\"row\"><h3>События</h3><span class=\"push mono\" id=\"total\"></span><button class=\"small\" id=\"clear\">Сбросить</button></div>\n"
    "<input class=\"wide\" type=\"search\" id=\"query\" placeholder=\"Якорь, адрес, инструкция…\" aria-label=\"Поиск по событиям\">\n"
    "<select id=\"module\" aria-label=\"Модуль\"></select><select id=\"thread\" aria-label=\"Процесс и поток\"></select>\n"
    "<select id=\"kind\" class=\"wide\" aria-label=\"Тип события\"><option value=\"\">Все события</option><option value=\"hit\">Якоря</option><option value=\"write\">Записи</option><option value=\"read\">Чтения</option><option value=\"error\">Ошибки</option></select>\n"
    "<div id=\"signals\" class=\"wide\" hidden>\n"
    "<select id=\"algorithm\" aria-label=\"Алгоритм\"></select><select id=\"confidence\" aria-label=\"Уверенность\"></select>\n"
    "</div>\n"
    "</div>\n"
    "<div id=\"list\" aria-label=\"Лента событий\"></div>\n"
    "<footer><span id=\"range\"></span><button class=\"push\" id=\"back\" aria-label=\"Назад\">←</button><button id=\"forward\" aria-label=\"Вперёд\">→</button></footer>\n"
    "</aside>\n"
    "<article id=\"details\"><div id=\"focus\">\n"
    "<div id=\"headline\" class=\"row\"></div><div class=\"row\" id=\"meta\"></div><div id=\"links\" class=\"row\"></div>\n"
    "<div id=\"reason\"></div>\n"
    "<div id=\"tabs\" class=\"tabs\" role=\"tablist\"></div>\n"
    "<div id=\"content\"></div>\n"
    "<details id=\"stats\" class=\"box pad\"><summary>Статистика плагина</summary><pre></pre></details>\n"
    "</div></article>\n"
    "</main>\n"
    "<noscript>Для просмотра отчёта включи JavaScript в браузере.</noscript>\n"
    "<script id=\"engine\">\n"
    "'use strict';\n"
    "const tag = '<script type=\"application/json\" data-anchor>';\n"
    "const maxImage = 512 * 1024 * 1024;\n"
    "const fileName = path => String(path || '').split('/').pop();\n"
    "const keyOf = h => [h.host_pid || 0, h.generation || 0, h.anchor, h.hit].join('/');\n"
    "const isFinding = h => h.event === 'crypto_match';\n"
    "const levels = {exact:'Точная инструкция', strong:'Сильное сходство', partial:'Частичное сходство', hint:'Общий признак'};\n"
    "const anchorName = h => isFinding(h) ? h.crypto.algorithm : h.name || '#' + h.anchor;\n"
    "const evidenceKey = (h, rip, bytes) => [h.host_pid || 0,h.cr3 || 0,rip,bytes].join('/');\n"
    "function validFinding(h) {\n"
    "  const x = h.crypto;\n"
    "  return !!x && typeof x === 'object' && typeof x.rule_id === 'string' && typeof x.reason === 'string' &&\n"
    "    typeof x.algorithm === 'string' && typeof x.confidence === 'string' && Object.hasOwn(levels,x.confidence) &&\n"
    "    Number.isSafeInteger(h.match) && h.match > 0 && Array.isArray(x.evidence) &&\n"
    "    x.evidence.length >= 1 && x.evidence.length <= 96 && x.evidence.every(v => v &&\n"
    "      typeof v.rip === 'string' && /^0x[0-9a-f]{1,16}$/i.test(v.rip) && typeof v.disas === 'string' &&\n"
    "      typeof v.bytes === 'string' && /^(?:[0-9a-f]{2}){1,16}$/i.test(v.bytes) &&\n"
    "      (v.rol == null || ([32,64].includes(v.bits) && Number.isInteger(v.rol) && v.rol>=0 && v.rol<v.bits))) &&\n",
    "    x.evidence[x.evidence.length-1].rip === h.rip;\n"
    "}\n"
    "const thread = h => (h.pid || h.host_pid || '—') + ' / ' + (h.tid || 'CPU ' + h.vcpu);\n"
    "const pc = h => h.module && h.rva ? h.module + '+' + h.rva : h.rip || h.pc || '—';\n"
    "const dumpList = h => !h ? [] : [\n"
    "  ...(h.dump_error || h.dump_va ? [['', h]] : []), ...Object.entries(h.dumps || {})\n"
    "];\n"
    "const dumpAt = (h, name) => new Map(dumpList(h)).get(name);\n"
    "const hex = n => n.toString(16).padStart(2, '0');\n"
    "const hexText = bytes => Array.from(bytes, hex).join('');\n"
    "const validSize = n => Number.isSafeInteger(n) && n >= 0 && n <= maxImage;\n"
    "function locationKey(h) {\n"
    "  if (isFinding(h)) return JSON.stringify(['crypto',h.crypto.rule_id,pc(h).toLowerCase()]);\n"
    "  return JSON.stringify([anchorName(h), h.access || 'hit', pc(h).toLowerCase()]);\n"
    "}\n"
    "function regValue(h, name) {\n"
    "  const value = h.regs && h.regs[name];\n"
    "  if (!h.module || !value) return value;\n"
    "  if (['rip','eip','ip'].includes(name) && h.rva) return pc(h).toLowerCase();\n",
    "  if (!/^0x[0-9a-f]{1,16}$/i.test(h.module_base) || !Number.isSafeInteger(h.module_size) || !/^0x[0-9a-f]{1,16}$/i.test(value)) return value;\n"
    "  const rva = BigInt(value) - BigInt(h.module_base);\n"
    "  return rva >= 0 && rva < h.module_size ? h.module.toLowerCase() + '+0x' + rva.toString(16) : value;\n"
    "}\n"
    "function availability(d) {\n"
    "  const m = d.page_map;\n"
    "  return !m || /^A+={0,2}$/.test(m.unreadable) ? '' : [m.first_offset,m.count,m.unreadable].join('/');\n"
    "}\n"
    "function differences(a, b) {\n"
    "  const changes = [];\n"
    "  if (!b) return ['нет пары'];\n"
    "  if (isFinding(a)) {\n"
    "    if (a.crypto.confidence !== b.crypto.confidence) changes.push('уверенность');\n"
    "    const bytes = x => x.crypto.evidence.map(v => v.bytes).join('/');\n"
    "    if (bytes(a) !== bytes(b)) changes.push('инструкции');\n"
    "    return changes;\n"
    "  }\n"
    "  if (a.access) {\n"
    "    for (const k of ['offset', 'size', 'value_hex', 'previous_hex']) {\n"
    "      if (a[k] !== b[k]) changes.push(k);\n"
    "    }\n"
    "  }\n"
    "  for (const k of new Set([...Object.keys(a.regs || {}), ...Object.keys(b.regs || {})])) {\n"
    "    if (regValue(a, k) !== regValue(b, k)) changes.push(k);\n"
    "  }\n"
    "  for (const field of ['values','saved']) {\n"
    "    const x = a[field] || {}, y = b[field] || {};\n"
    "    for (const k of new Set([...Object.keys(x), ...Object.keys(y)])) {\n"
    "      if (x[k] !== y[k]) changes.push(field + '.' + k);\n"
    "    }\n"
    "  }\n"
    "  if (a.onchange !== b.onchange) changes.push('onchange');\n"
    "  const names = new Set([...dumpList(a), ...dumpList(b)].map(([name]) => name));\n"
    "  for (const name of names) {\n"
    "    const x = dumpAt(a, name), y = dumpAt(b, name);\n"
    "    if (!x || !y || x.dump_error !== y.dump_error || x.captured_len !== y.captured_len ||\n"
    "        (x.sha256 && y.sha256 ? x.sha256 !== y.sha256 : x.xxh64 !== y.xxh64) ||\n"
    "        availability(x) !== availability(y)) {\n"
    "      changes.push(name || 'дамп');\n"
    "    }\n"
    "  }\n"
    "  return changes;\n"
    "}\n"
    "function pairRuns(a, b) {\n"
    "  const buckets = new Map(), pairs = new Map(), used = new Set();\n"
    "  for (const h of b.rows) {\n"
    "    const k = locationKey(h);\n"
    "    if (!buckets.has(k)) buckets.set(k, {list: [], next: 0});\n"
    "    buckets.get(k).list.push(h);\n"
    "  }\n"
    "  for (const h of a.rows) {\n"
    "    const v = buckets.get(locationKey(h));\n"
    "    const other = v && v.list[v.next++];\n"
    "    if (other) used.add(other);\n"
    "    pairs.set(h, {other, changes: differences(h, other)});\n"
    "  }\n"
    "  return {pairs, extra: b.rows.filter(h => !used.has(h))};\n"
    "}\n"
    "class Run {\n"
    "  constructor() {\n"
    "    this.rows = []; this.files = new Map(); this.parts = new Map(); this.local = new Map();\n"
    "    this.byHit = new Map(); this.tails = new Map(); this.prev = new Map(); this.next = new Map();\n"
    "    this.exits = []; this.start = null; this.bad = 0;\n"
    "    this.findings = []; this.related = new Map();\n"
    "  }\n"
    "  add(row) {\n"
    "    if (!row || typeof row.event !== 'string') throw Error('Нет поля event');\n"
    "    if (row.event === 'snapshot_data') {\n"
    "      if (!this.parts.has(row.file)) this.parts.set(row.file, []);\n"
    "      this.parts.get(row.file).push(row);\n"
    "    } else if (row.event === 'plugin_start') {\n"
    "      if (!Number.isSafeInteger(row.ts)) throw Error('Нет времени начала');\n"
    "      this.start = row;\n"
    "    }\n"
    "    else if (row.event === 'plugin_exit') this.exits.push(row);\n"
    "    else if (row.event === 'history_after') {\n"
    "      if (!Array.isArray(row.history_after)) throw Error('Нет блоков');\n"
    "      this.tails.set(keyOf(row), row);\n"
    "    }\n"
    "    else if (isFinding(row) || row.event === 'anchor_hit' || row.event === 'memory_access') {\n"
    "      if (!Number.isSafeInteger(row.ts) || typeof row.rip !== 'string' ||\n"
    "          (isFinding(row) ? !validFinding(row) : !Number.isSafeInteger(row.hit) || !Number.isSafeInteger(row.anchor)) ||\n"
    "          [row.name,row.module,row.rva,row.process].some(s => s != null && typeof s !== 'string') ||\n"
    "          dumpList(row).some(([, d]) => !d || typeof d !== 'object') ||\n"
    "          (row.history && !Array.isArray(row.history)) || (row.callstack && !Array.isArray(row.callstack))) {\n"
    "        throw Error('Неверное событие');\n"
    "      }\n"
    "      this.rows.push(row);\n",
    "      if (isFinding(row)) { this.findings.push(row); return; }\n"
    "      if (row.event === 'anchor_hit') this.byHit.set(keyOf(row), row);\n"
    "      for (const [, d] of dumpList(row)) {\n"
    "        if (!d || !d.dump_path) continue;\n"
    "        const name = fileName(d.dump_path);\n"
    "        this.files.set(name, this.files.has(name) ? null : d);\n"
    "      }\n"
    "    }\n"
    "  }\n"
    "  finish() {\n"
    "    this.rows.sort((a, b) => a.ts - b.ts || (a.anchor ?\? -1) - (b.anchor ?\? -1) ||\n"
    "      (a.hit || a.match) - (b.hit || b.match) || (a.watch_event || 0) - (b.watch_event || 0));\n"
    "    if (this.findings.length && this.byHit.size) {\n"
    "      // Only index instructions for which there is an actual anchor. Compare\n"
    "      // the instruction bytes too, since an address can be reused by new code.\n"
    "      const wanted = new Map();\n"
    "      for (const h of this.byHit.values()) if (h.insn_hex)\n"
    "        wanted.set(evidenceKey(h, h.rip, h.insn_hex), []);\n"
    "      for (const h of this.findings) for (const v of h.crypto.evidence) {\n"
    "        const links = wanted.get(evidenceKey(h,v.rip,v.bytes));\n"
    "        if (links) links.push(h);\n"
    "      }\n"
    "      for (const h of this.byHit.values()) {\n"
    "        const links = wanted.get(evidenceKey(h,h.rip,h.insn_hex));\n"
    "        if (links && links.length) this.related.set(h,links);\n"
    "      }\n"
    "    }\n"
    "    const last = new Map();\n"
    "    for (const h of this.rows) {\n"
    "      if (h.access || isFinding(h)) continue;\n"
    "      const k = [h.host_pid, h.generation, h.anchor, h.cr3, thread(h)].join('/');\n"
    "      if (last.has(k)) this.prev.set(h, last.get(k));\n"
    "      last.set(k, h);\n"
    "      const source = this.source(h);\n"
    "      if (source) this.next.set(source,h);\n"
    "    }\n"
    "    return this;\n"
    "  }\n"
    "  source(h) {\n"
    "    if (h.access) return this.byHit.get(keyOf(h));\n"
    "    if (!h.linked_hit) return;\n"
    "    return this.byHit.get(keyOf({host_pid:h.host_pid, generation:h.linked_generation,\n"
    "                                 anchor:h.linked_anchor, hit:h.linked_hit}));\n"
    "  }\n"
    "}\n"
    "function parseRun(text) {\n"
    "  const run = new Run();\n"
    "  for (let line of text.split('\\n')) {\n"
    "    if (line.startsWith(tag) && line.trimEnd().endsWith('<' + '/script>')) {\n"
    "      line = line.trimEnd().slice(tag.length, -9);\n"
    "    } else if (!line.trimStart().startsWith('{\"')) continue;\n"
    "    try { run.add(JSON.parse(line)); } catch (_) { run.bad++; }\n"
    "  }\n"
    "  if (!run.start && !run.rows.length) throw Error('Выбери HTML или JSONL от Anchor');\n"
    "  return run.finish();\n"
    "}\n"
    "function unreadable(d) {\n"
    "  const m = d.page_map;\n"
    "  if (!m) return () => false;\n"
    "  const bits = atob(m.unreadable);\n"
    "  if (m.page_size !== 4096 || !validSize(m.first_offset) || m.first_offset >= 4096 ||\n"
    "      !validSize(m.count) || m.count !== Math.ceil((m.first_offset + (d.req_len || d.captured_len)) / 4096) ||\n"
    "      bits.length !== Math.ceil(m.count / 8)) throw Error('Повреждена карта страниц');\n"
    "  return i => {\n"
    "    const page = Math.floor((m.first_offset + i) / 4096);\n"
    "    return !!(bits.charCodeAt(page >> 3) & (1 << (page & 7)));\n"
    "  };\n"
    "}\n"
    "async function payload(run, d) {\n"
    "  const name = fileName(d.dump_path), n = d.dumped_len;\n"
    "  if (!validSize(n) || n > d.captured_len) throw Error('Неверный размер ' + name);\n"
    "  const parts = run.parts.get(name);\n"
    "  if (parts || !n) {\n"
    "    const data = new Uint8Array(n);\n"
    "    let pos = 0;\n"
    "    for (const chunk of parts || []) {\n"
    "      if (chunk.offset !== pos || typeof chunk.data !== 'string' || chunk.data.length > 262144) {\n"
    "        throw Error('Неверный фрагмент ' + name);\n"
    "      }\n"
    "      const raw = atob(chunk.data);\n"
    "      if (!raw.length || pos + raw.length > n) throw Error('Лишние байты в ' + name);\n"
    "      for (let i = 0; i < raw.length; i++) data[pos++] = raw.charCodeAt(i);\n"
    "    }\n"
    "    if (pos !== n) throw Error('Неполный файл ' + name);\n"
    "    return data;\n"
    "  }\n"
    "  const plain = name.endsWith('.zst') && run.local.get(name.slice(0, -4));\n"
    "  const file = plain || run.local.get(name);\n"
    "  if (!file) throw Error('Добавь файл ' + name + ' через «Выбрать дампы»');\n"
    "  let stream = file.stream();\n",
    "  if (!plain && d.compression === 'zstd') {\n"
    "    try { stream = stream.pipeThrough(new DecompressionStream('zstd')); }\n"
    "    catch (_) { throw Error('Распакуй ' + name + ' и добавь файл без .zst'); }\n"
    "  }\n"
    "  const reader = stream.getReader(), data = new Uint8Array(n);\n"
    "  let pos = 0;\n"
    "  for (;;) {\n"
    "    const {value, done} = await reader.read();\n"
    "    if (done) break;\n"
    "    if (pos + value.length > n) { await reader.cancel(); throw Error('Файл длиннее ожидаемого'); }\n",
    "    data.set(value, pos); pos += value.length;\n"
    "  }\n"
    "  if (pos !== n) throw Error('Неполный файл ' + name);\n"
    "  return data;\n"
    "}\n"
    "async function restore(run, d) {\n"
    "  if (!d || d.dump_error) throw Error(d && d.dump_error || 'Нет дампа');\n"
    "  const len = d.captured_len, chain = [], visited = new Set();\n"
    "  if (!len || !validSize(len)) throw Error('Неверный размер снимка');\n"
    "  for (let p = d; ; ) {\n"
    "    if (!p) throw Error('Не найдена база снимка');\n"
    "    if (visited.has(p)) throw Error('Цикл в цепочке снимков');\n"
    "    visited.add(p);\n"
    "    if (p.captured_len !== len) throw Error('Не совпадает размер базы');\n"
    "    if (p.dedup_of) { p = run.files.get(p.dedup_of); continue; }\n"
    "    if (!p.dump_path || run.files.get(fileName(p.dump_path)) !== p) throw Error('Неоднозначное имя дампа');\n"
    "    chain.push(p);\n"
    "    if (p.snapshot_kind !== 'delta') break;\n"
    "    p = run.files.get(p.base_path);\n"
    "  }\n"
    "  const full = chain.pop();\n"
    "  if (full.dumped_len !== len) throw Error('Неверный размер полного снимка');\n"
    "  const bytes = await payload(run, full);\n"
    "  while (chain.length) {\n"
    "    const part = chain.pop(), patch = await payload(run, part);\n"
    "    let pos = 0, end = 0;\n"
    "    if (!Array.isArray(part.changed_ranges)) throw Error('Нет индекса дельты');\n"
    "    for (const r of part.changed_ranges) {\n"
    "      if (!validSize(r.off) || !validSize(r.len) || !r.len || r.off < end ||\n"
    "          r.off + r.len > len || pos + r.len > patch.length) throw Error('Неверный диапазон дельты');\n"
    "      bytes.set(patch.subarray(pos, pos + r.len), r.off);\n"
    "      pos += r.len; end = r.off + r.len;\n"
    "    }\n"
    "    if (pos !== patch.length || pos !== part.changed_bytes) throw Error('Неверная длина дельты');\n"
    "  }\n"
    "  if (d.sha256) {\n"
    "    if (!globalThis.crypto || !crypto.subtle) throw Error('Открой отчёт локально для проверки SHA-256');\n"
    "    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));\n"
    "    if (hexText(digest) !== d.sha256) throw Error('Не совпадает SHA-256 снимка');\n"
    "  }\n"
    "  return {bytes, hole:unreadable(d)};\n"
    "}\n"
    "</script>\n"
    "<script id=\"viewer\">\n"
    "'use strict';\n"
    "document.addEventListener('DOMContentLoaded', () => {\n"
    "  const $ = id => document.getElementById(id);\n"
    "  const el = (tagName, cls, value) => {\n"
    "    const item = document.createElement(tagName);\n"
    "    if (cls) item.className = cls;\n"
    "    if (value !== undefined) item.textContent = value;\n"
    "    return item;\n"
    "  };\n"
    "  const button = (text, fn, cls) => {\n"
    "    const b = el('button', cls, text);\n"
    "    b.onclick = fn;\n"
    "    return b;\n"
    "  };\n"
    "  const fmt = n => Number(n).toLocaleString('ru-RU');\n"
    "  const label = h => anchorName(h) + ' · ' + (isFinding(h) ? h.match : h.hit);\n"
    "  const type = h => isFinding(h) ? 'Криптография' : h.access === 'write' ? 'Запись' : h.access ? 'Чтение' : 'Якорь';\n"
    "  const hasError = h => h.watch_error || h.link_error || dumpList(h).some(([, d]) => d.dump_error);\n"
    "  const info = s => { $('notice').textContent = s; $('notice').hidden = !s; resize(); };\n"
    "  const resize = () => document.documentElement.style.setProperty('--top', $('notice').offsetHeight +\n"
    "    $('compare').offsetHeight + document.querySelector('header').offsetHeight + 'px');\n"
    "  const mainRun = new Run();\n"
    "  for (const script of document.querySelectorAll('script[data-anchor]')) {\n"
    "    try { mainRun.add(JSON.parse(script.textContent)); } catch (_) { mainRun.bad++; }\n"
    "    script.remove();\n"
    "  }\n"
    "  mainRun.finish();\n"
    "  let active = mainRun, second = null, comparison, selected, matched, filtered = [], page = 0;\n"
    "  let tab = '', stream = '', rendering = 0, importId = 0, importedName = '';\n",
    "  const pageSize = 100;\n"
    "  const now = h => ' +' + ((h.ts - (active.start || active.rows[0]).ts) / 1000).toFixed(3) + ' мс';\n"
    "  function populate(id, title, values) {\n"
    "    const select = $(id);\n"
    "    select.replaceChildren(new Option(title, ''));\n"
    "    const counts = new Map();\n"
    "    for (const s of values) if (s) counts.set(s, (counts.get(s) || 0) + 1);\n"
    "    for (const [s, n] of counts) select.add(new Option(s + ' (' + n + ')', s));\n"
    "    select.disabled = !counts.size;\n"
    "  }\n"
    "  function load(preferred) {\n"
    "    comparison = second ? pairRuns(active, second) : null;\n"
    "    $('compare').hidden = !comparison;\n"
    "    $('status').textContent = 'Срабатывания ' + fmt(active.byHit.size) + '  ·  Память ' +\n"
    "      fmt(active.rows.length - active.byHit.size - active.findings.length) +\n"
    "      (active.findings.length ? '  ·  Криптография ' + fmt(active.findings.length) : '');\n"
    "    $('status').title = active.start ? new Date(active.start.ts / 1000).toLocaleString('ru-RU') : '';\n"
    "    if (comparison) {\n"
    "      const pairs = [...comparison.pairs.values()];\n"
    "      $('comparison').textContent = (active === mainRun ? 'A ↔ B' : 'B ↔ A') + '  ·  ' + importedName +\n"
    "        '  ·  с отличиями ' + fmt(pairs.filter(x => x.other && x.changes.length).length) +\n"
    "        '  ·  без пары здесь ' + fmt(pairs.filter(x => !x.other).length) + '  ·  там ' + fmt(comparison.extra.length);\n"
    "    }\n"
    "    $('kind').querySelectorAll('[data-compare], [data-finding]').forEach(x => x.remove());\n"
    "    const findings = active.findings;\n"
    "    $('signals').hidden = !findings.length;\n"
    "    if (findings.length) {\n"
    "      const option = new Option('Криптография (' + fmt(findings.length) + ')','crypto');\n"
    "      option.dataset.finding = '1';\n"
    "      $('kind').add(option,1);\n"
    "      populate('algorithm','Все алгоритмы',findings.map(h => h.crypto.algorithm));\n"
    "      populate('confidence','Все уровни',findings.map(h => levels[h.crypto.confidence]));\n"
    "    }\n"
    "    if (second) for (const [k,v] of [['diff','Есть отличия'], ['missing','Нет пары']]) {\n"
    "      const option = new Option(v, k); option.dataset.compare = '1'; $('kind').add(option);\n"
    "    }\n"
    "    populate('module', 'Все модули', active.rows.map(h => h.module));\n"
    "    populate('thread', 'Все потоки', active.rows.map(thread));\n"
    "    $('stats').querySelector('pre').textContent = JSON.stringify([active.start, ...active.exits].filter(Boolean), null, 2);\n"
    "    $('stats').hidden = !active.start && !active.exits.length;\n"
    "    const bad = active.bad + (second ? second.bad : 0);\n"
    "    const warnings = [];\n"
    "    if (bad) warnings.push('Не удалось прочитать записей ' + bad + '.');\n"
    "    if (active.exits.some(x => x.crypto_limit_reached)) warnings.push('Достигнут лимит находок crypto_limit.');\n"
    "    if (active.exits.some(x => x.crypto_site_overflow)) warnings.push('Часть кода не проверена из-за лимита мест наблюдения.');\n"
    "    info(warnings.join(' '));\n"
    "    clear(preferred);\n"
    "  }\n"
    "  function clear(preferred) {\n"
    "    for (const id of ['query', 'kind', 'thread', 'module', 'algorithm', 'confidence']) $(id).value = '';\n"
    "    filter(preferred);\n"
    "  }\n"
    "  function filter(preferred) {\n"
    "    const q = $('query').value.toLowerCase().trim(), m = $('module').value, t = $('thread').value, k = $('kind').value;\n"
    "    const alg = $('algorithm').value, grade = $('confidence').value;\n"
    "    filtered = active.rows.filter(h => {\n"
    "      const c = isFinding(h) && h.crypto;\n"
    "      if ((alg && (!c || alg !== c.algorithm)) || (grade && (!c || grade !== levels[c.confidence]))) return false;\n"
    "      if ((m && h.module !== m) || (t && thread(h) !== t)) return false;\n"
    "      if (k === 'error') { if (!hasError(h)) return false; }\n"
    "      else if (k === 'diff' || k === 'missing') {\n"
    "        const pair = comparison.pairs.get(h);\n"
    "        if (k === 'diff' ? !pair.other || !pair.changes.length : pair.other) return false;\n"
    "      } else if (k && k !== (c ? 'crypto' : h.access || 'hit')) return false;\n",
    "      if (q && c && ([c.rule_id,c.algorithm,c.reason,levels[c.confidence]].join(' ').toLowerCase().includes(q) ||\n"
    "          c.evidence.some(v => [v.rip,v.disas,v.bytes].join(' ').toLowerCase().includes(q)))) return true;\n"
    "      return !q || [anchorName(h), h.rip, pc(h), h.process, h.disas, h.symbol, h.access_va, h.dump_va,\n"
    "        h.value_hex, h.pid, h.tid, h.hit, ...dumpList(h).map(([name]) => name)].join(' ').toLowerCase().includes(q);\n"
    "    });\n"
    "    const h = filtered.includes(preferred) ? preferred : filtered[0];\n"
    "    page = Math.max(0, Math.floor(filtered.indexOf(h) / pageSize));\n"
    "    list(h);\n"
    "  }\n"
    "  function list(h) {\n"
    "    $('list').replaceChildren(); $('list').scrollTop = 0;\n"
    "    const start = page * pageSize, end = Math.min(filtered.length, start + pageSize);\n"
    "    $('total').textContent = fmt(filtered.length) + ' / ' + fmt(active.rows.length);\n"
    "    $('range').textContent = filtered.length ? fmt(start + 1) + '–' + fmt(end) + ' из ' + fmt(filtered.length) : 'Нет событий';\n"
    "    $('back').disabled = page === 0;\n"
    "    $('forward').disabled = end === filtered.length;\n",
    "    for (const row of filtered.slice(start, end)) {\n"
    "      const b = button('', () => select(row), 'item');\n"
    "      b.dataset.index = String($('list').childElementCount + start);\n"
    "      const n = el('span', 'name');\n"
    "      const color = hasError(row) ? 'err' : isFinding(row) ? 'grade' : row.access === 'write' ? 'warn' : row.access ? 'blue' : 'mint';\n"
    "      n.append(el('span', 'dot ' + color), el('span', 'cut', row.access ? type(row) + ' +' + row.offset : label(row)));\n"
    "      const pair = comparison && comparison.pairs.get(row);\n"
    "      const flag = pair && pair.changes.length ? (pair.other ? ' ≠' : ' ∅') : '';\n"
    "      b.append(n, el('span', 'n', now(row) + flag), el('span', 'addr cut', pc(row)),\n"
    "               el('code', '', row.tid ? 'TID ' + row.tid : 'CPU ' + row.vcpu));\n"
    "      if (isFinding(row)) {\n"
    "        const c = row.crypto;\n"
    "        b.classList.add('finding',c.confidence);\n"
    "        b.append(el('span','rule cut',c.rule_id),el('span','level grade',levels[c.confidence]));\n"
    "        b.title = c.reason;\n"
    "      }\n"
    "      $('list').append(b);\n"
    "    }\n"
    "    select(h || filtered[start]);\n"
    "  }\n"
    "  function jump(h) {\n"
    "    const idx = filtered.indexOf(h);\n"
    "    if (idx < 0) return clear(h);\n"
    "    if (Math.floor(idx / pageSize) !== page) { page = Math.floor(idx / pageSize); list(h); }\n"
    "    else select(h);\n"
    "  }\n"
    "  function select(h) {\n"
    "    selected = h;\n"
    "    const pair = h && comparison && comparison.pairs.get(h);\n"
    "    matched = pair ? pair.other : active.prev.get(h);\n"
    "    for (const b of $('list').children) {\n"
    "      const chosen = filtered[Number(b.dataset.index)] === h;\n"
    "      b.setAttribute('aria-current', chosen);\n"
    "      if (chosen) {\n"
    "        const list = $('list'), r = b.getBoundingClientRect(), l = list.getBoundingClientRect();\n"
    "        if (r.bottom > l.bottom) list.scrollTop += r.bottom - l.bottom;\n"
    "        if (r.top < l.top) list.scrollTop -= l.top - r.top;\n"
    "      }\n"
    "    }\n"
    "    $('details').scrollTop = 0;\n"
    "    for (const id of ['headline', 'meta', 'links', 'reason', 'tabs', 'content']) $(id).replaceChildren();\n"
    "    rendering++;\n"
    "    if (!h) {\n"
    "      $('content').append(el('div', 'box hint', active.rows.length ? 'По этим фильтрам событий нет.' :\n"
    "        active.start && active.start.crypto ? 'Совпадений нет. Проверь фильтры, уровень crypto_min и доступность инструкций.' :\n"
    "        'Якоря не сработали. Счётчики по каждому якорю есть в статистике плагина.'));\n"
    "      return;\n"
    "    }\n"
    "    const c = isFinding(h) && h.crypto;\n"
    "    $('headline').append(el('h2','',c ? c.algorithm : pc(h)),\n"
    "      el('span','badge',c ? (c.confidence === 'exact' ? 'Инструкция' : c.confidence === 'hint' ? 'Операция' : 'Гипотеза') +\n"
    "        ' · ' + h.match : type(h) + ' · ' + label(h)),el('span','push dim mono',now(h)));\n"
    "    if (c) {\n"
    "      const panel = $('reason'), bar = el('div','row');\n"
    "      panel.className = 'finding ' + c.confidence;\n"
    "      bar.append(el('code','rule',c.rule_id), el('span','grade',levels[c.confidence]));\n"
    "      panel.append(bar,el('p','',c.reason));\n"
    "      if (c.confidence === 'exact') panel.append(el('p','dim','Совпала инструкция. Её могут применять и в других алгоритмах.'));\n"
    "    }\n"
    "    const fields = [h.process, c && pc(h), h.module && h.rip, !c && h.disas, h.symbol, 'CPU ' + h.vcpu,\n"
    "      h.pid && 'PID ' + h.pid, h.tid && 'TID ' + h.tid, h.host_pid && 'QEMU ' + h.host_pid,\n"
    "      h.onchange && 'onchange ' + (h.previous_value ? h.previous_value + ' → ' : '') + h.onchange,\n"
    "      h.watch_error, h.link_error];\n"
    "    if (!h.access && h.watch_va) fields.push('watch ' + h.watch_va + ' · ' + fmt(h.watch_len) + ' Б');\n"
    "    for (const f of fields) if (f) $('meta').append(el('span','mono',f));\n"
    "    if (pair) $('links').append(el('span', pair.changes.length ? 'warn' : 'mint',\n"
    "      pair.other ? 'Пара ' + pc(pair.other) + ' · ' + label(pair.other) +\n"
    "        (pair.changes.length ? '  ·  Отличия: ' + pair.changes.join(', ') : '  ·  Совпадает') : 'Во втором запуске нет пары'));\n"
    "    for (const [title, dest] of [['К якорю',active.source(h)], ['К выходу',active.next.get(h)]]) {\n"
    "      if (dest) $('links').append(button(title + ' · ' + label(dest), () => jump(dest), 'small'));\n",
    "    }\n"
    "    for (const dest of active.related.get(h) || [])\n"
    "      $('links').append(button(dest.crypto.algorithm + ' · ' + dest.crypto.rule_id, () => jump(dest), 'small'));\n"
    "    const names = [];\n"
    "    if (c) names.push(['evidence','Инструкции · ' + c.evidence.length]);\n"
    "    if (h.access) names.push(['access','Доступ к памяти']);\n"
    "    if (dumpList(h).length) names.push(['memory','Память']);\n"
    "    if (h.regs || h.values || h.saved) names.push(['regs','Регистры и значения']);\n"
    "    if (h.callstack || h.stack || h.history || h.history_after_requested) names.push(['trace','Стек и путь']);\n"
    "    names.push(['json','JSON']);\n",
    "    if (c || !names.some(x => x[0] === tab) || tab === 'access') tab = names[0][0];\n"
    "    for (const [id, title] of names) {\n"
    "      const b = button(title, () => { tab = id; draw(); });\n"
    "      b.dataset.tab = id; b.setAttribute('role','tab'); $('tabs').append(b);\n"
    "    }\n"
    "    draw();\n"
    "  }\n"
    "  function draw() {\n"
    "    const body = $('content'), h = selected, token = ++rendering;\n"
    "    body.replaceChildren();\n"
    "    for (const b of $('tabs').children) b.setAttribute('aria-selected', b.dataset.tab === tab);\n"
    "    if (tab === 'memory') memory(h, token).catch(e => {\n"
    "      if (token === rendering) body.append(el('p','err',e.message));\n"
    "    });\n"
    "    if (tab === 'evidence') {\n"
    "      const turns = h.crypto.evidence.some(x => x.rol != null || x.unknown_shuffle);\n"
    "      const box = el('div','box asm'), t = el('table'), head = el('tr');\n"
    "      for (const name of ['Адрес','Инструкция','Байты',...(turns ? ['Поворот влево'] : [])])\n"
    "        head.append(el('th',name === 'Байты' ? 'encoding' : '',name));\n"
    "      t.append(head);\n"
    "      for (const v of h.crypto.evidence) {\n"
    "        const turn = v.rol != null || v.unknown_shuffle;\n"
    "        const line = el('tr', turn ? 'turn' : ''), asm = el('td','');\n"
    "        const mnemonic = v.disas.trim().split(/\\s+/)[0];\n"
    "        asm.append(el('span','op',mnemonic), document.createTextNode(v.disas.trim().slice(mnemonic.length)));\n"
    "        const amount = v.unknown_shuffle ? 'Маска неизвестна' : v.rol != null ? v.rol + ' из ' + v.bits + ' бит' : '';\n"
    "        line.append(el('td','',v.rip),asm,el('td','encoding',v.bytes.match(/../g).join(' ')));\n"
    "        if (turns) line.append(el('td','rotation',amount));\n"
    "        t.append(line);\n"
    "      }\n"
    "      box.append(t);\n"
    "      body.append(box,el('p','dim','Показаны инструкции, по которым сработало правило. Адрес события соответствует последней из них.'));\n"
    "      if (active.start && active.start.crypto_compact) body.append(el('p','dim','Компактный режим · один пример на правило в блоке QEMU.'));\n"
    "    }\n"
    "    if (tab === 'regs') {\n"
    "      for (const [name, title] of [['regs','Регистры'],['values','Выражения'],['saved','Сохранено']]) {\n"
    "        if (!h[name]) continue;\n"
    "        const old = matched && matched[name], data = h[name];\n"
    "        const rows = Object.entries(data).map(([k,v]) => [k, old && old[k], v]);\n"
    "        table(body, [title, second ? 'Другой запуск' : 'До', 'Сейчас'], rows, k =>\n"
    "          old && (name === 'regs' ? regValue(h, k) !== regValue(matched, k) : old[k] !== data[k]));\n"
    "      }\n"
    "    }\n"
    "    if (tab === 'access') {\n"
    "      const rows = [['Адрес инструкции',pc(h)], ['Адрес доступа',h.access_va], ['Размер доступа',h.access_size],\n"
    "        ['Буфер',h.watch_va], ['Смещение',h.offset], ['Байт в диапазоне',h.size]];\n"
    "      if (h.previous_hex) rows.push(['Было',h.previous_hex]);\n"
    "      rows.push([h.access === 'write' ? 'Записано' : 'Прочитано',h.value_hex]);\n"
    "      if (matched) rows.push(['Другой запуск',matched.value_hex]);\n"
    "      table(body,['Поле','Значение'],rows);\n"
    "    }\n"
    "    if (tab === 'trace') {\n"
    "      const tail = active.tails.get(keyOf(h));\n"
    "      for (const [name, arr, reason] of [['Стек вызовов',h.callstack,h.callstack_stop],\n"
    "        ['Блоки до',h.history],['Блоки после',tail && tail.history_after,tail && tail.reason]]) {\n"
    "        if (arr) table(body,['#',name,'Адрес'],arr.map((x,i) => [i,pc(x),x.pc]));\n"
    "        if (reason) body.append(el('p','dim',name + ' · ' + reason));\n"
    "      }\n"
    "      if (h.history_after_requested && !tail) body.append(el('p','warn','Нет продолжения трассы'));\n"
    "      if (h.stack) body.append(el('pre','box pad',h.stack.va + '\\n' + (h.stack.hex || '').replace(/.{32}/g,'$&\\n')));\n"
    "    }\n"
    "    if (tab === 'json') {\n"
    "      const raw = el('div','box pad'); raw.id = 'raw';\n"
    "      for (const o of [h, !h.access && active.tails.get(keyOf(h)), second && matched])\n"
    "        if (o) raw.append(el('pre','',JSON.stringify(o, null, 2)));\n"
    "      body.append(raw);\n"
    "    }\n"
    "  }\n"
    "  function table(body, head, rows, mod) {\n"
    "    const box = el('div','box'), t = el('table'), tr = el('tr');\n",
    "    for (const cell of head) tr.append(el('th','',cell));\n"
    "    t.append(tr);\n"
    "    for (const row of rows) {\n"
    "      const line = el('tr',mod && mod(row[0]) ? 'mod' : '');\n"
    "      for (const val of row) line.append(el('td','',val == null ? '—' : val));\n"
    "      t.append(line);\n"
    "    }\n"
    "    box.append(t); body.append(box);\n"
    "  }\n"
    "  function graph(box, h, streamName) {\n"
    "    const points = active.rows.filter(x => !x.access && x.anchor === h.anchor &&\n"
    "      x.host_pid === h.host_pid && x.generation === h.generation &&\n"
    "      Number.isFinite((dumpAt(x,streamName) || {}).entropy));\n"
    "    if (!points.length) return;\n"
    "    const pos = points.indexOf(h);\n"
    "    const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');\n"
    "    function shape(name, values) {\n"
    "      const o = document.createElementNS(svg.namespaceURI,name);\n",
    "      for (const [k,v] of Object.entries(values)) o.setAttribute(k,v);\n"
    "      svg.append(o);\n"
    "    }\n"
    "    const width = 300, height = 50;\n"
    "    svg.setAttribute('class','graph'); svg.setAttribute('viewBox','0 0 300 50'); svg.setAttribute('preserveAspectRatio','none');\n"
    "    svg.setAttribute('role','img'); svg.setAttribute('aria-label','Энтропия по срабатываниям');\n"
    "    const values = points.map(x => dumpAt(x,streamName).entropy);\n"
    "    let lo = 8, hi = 0;\n"
    "    for (const v of values) { lo = Math.min(lo,v); hi = Math.max(hi,v); }\n"
    "    const x = i => points.length === 1 ? width / 2 : 5 + i * (width - 10) / (points.length - 1);\n"
    "    const y = i => hi === lo ? height / 2 : 44 - (values[i] - lo) / (hi - lo) * 38;\n"
    "    for (const v of [6,25,44]) shape('line',{x1:0,x2:width,y1:v,y2:v});\n"
    "    const poly = [];\n"
    "    for (let i = 0; i < points.length; i += Math.ceil(points.length / 900)) poly.push(x(i) + ',' + y(i));\n"
    "    poly.push(x(points.length-1) + ',' + y(points.length-1));\n"
    "    shape('polyline',{points:poly.join(' ')});\n"
    "    if (pos >= 0) shape('circle',{cx:x(pos),cy:y(pos),r:4});\n"
    "    const hint = document.createElementNS(svg.namespaceURI,'title');\n"
    "    svg.append(hint);\n"
    "    const index = e => Math.min(points.length - 1,Math.max(0,Math.round(\n"
    "      ((e.clientX - svg.getBoundingClientRect().left) * width / svg.clientWidth - 5) / (width - 10) * (points.length - 1))));\n"
    "    svg.onmousemove = e => { const i = index(e); hint.textContent = label(points[i]) + '  ·  ' + values[i].toFixed(4) + ' бит/байт'; };\n"
    "    svg.onclick = e => jump(points[index(e)]);\n"
    "    box.append(svg);\n"
    "  }\n"
    "  async function memory(h, token) {\n"
    "    const body = $('content'), dumps = dumpList(h);\n"
    "    if (!dumpAt(h,stream)) stream = dumps[0][0];\n"
    "    const d = dumpAt(h,stream);\n"
    "    const run = active, ref = second || run;\n"
    "    const previous = d.previous_hit || d.base_hit;\n"
    "    const base = !second && previous && run.byHit.get(keyOf({...h,hit:previous}));\n"
    "    const reference = base || matched, other = dumpAt(reference,stream);\n"
    "    const tools = el('div','tools'), select = el('select');\n"
    "    select.setAttribute('aria-label','Дамп'); select.id = 'stream';\n"
    "    for (const [name] of dumps) select.add(new Option(name || 'Основной дамп',name));\n"
    "    select.value = stream;\n"
    "    select.onchange = () => { stream = select.value; draw(); };\n"
    "    const attachments = el('label','button push','Выбрать дампы');\n"
    "    const input = el('input','file'); input.type = 'file'; input.multiple = true; input.id = 'files';\n"
    "    input.onchange = () => {\n"
    "      for (const file of input.files) run.local.set(file.name,file);\n"
    "      draw();\n"
    "    };\n"
    "    attachments.title = 'Добавить недостающие файлы для текущего запуска';\n"
    "    attachments.append(input);\n"
    "    const save = button('Скачать .bin',null,'primary'); save.id = 'save'; save.disabled = true;\n"
    "    tools.append(select,attachments,save); body.append(tools);\n"
    "    const path = el('div','path',d.dump_path || (d.dedup_of ? 'Копия ' + d.dedup_of : ''));\n"
    "    path.id = 'summary'; body.append(path);\n"
    "    if (d.dump_error) { body.append(el('div','box pad err',d.dump_error + '  ' + (d.write_error || ''))); return; }\n"
    "    const metrics = el('div','box metrics');\n"
    "    function metric(name,value) {\n"
    "      const cell = el('div'); cell.append(el('div','label',name),el('strong','',value)); metrics.append(cell);\n"
    "    }\n"
    "    metric('Снимок',d.dedup_of ? 'Копия' : d.snapshot_kind === 'delta' ? 'Дельта' : 'Полный');\n"
    "    metric('Байт',fmt(d.captured_len));\n"
    "    if (d.modified_bytes != null) metric('Изменено',fmt(d.modified_bytes));\n",
    "    if (d.read_len < d.req_len) metric('Не прочитано',fmt(d.req_len - d.read_len));\n"
    "    if (Number.isFinite(d.entropy)) metric('Энтропия',d.entropy.toFixed(4));\n"
    "    graph(metrics,h,stream); body.append(metrics);\n"
    "    const message = el('div','','Собираю снимок…'); message.id = 'message'; body.append(message);\n"
    "    let data, prev;\n"
    "    try { data = await restore(run,d); } catch (e) { message.textContent = e.message; return; }\n"
    "    if (token !== rendering) return;\n"
    "    const {bytes,hole} = data;\n"
    "    message.textContent = '';\n"
    "    save.disabled = false;\n"
    "    save.onclick = () => {\n"
    "      const a = el('a');\n"
    "      a.href = URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));\n"
    "      a.download = ('anchor-' + h.anchor + '-' + h.hit + (stream ? '-' + stream : '') + '.bin').replace(/[^\\w.-]/g,'_');\n"
    "      a.click(); setTimeout(() => URL.revokeObjectURL(a.href),30000);\n"
    "    };\n"
    "    if (other && !other.dump_error) {\n"
    "      try {\n"
    "        prev = other.sha256 && d.sha256 === other.sha256 && d.captured_len === other.captured_len ?\n"
    "          {bytes,hole:unreadable(other)} : await restore(ref,other);\n"
    "      } catch (e) { message.textContent = 'Для сравнения: ' + e.message; }\n"
    "    }\n"
    "    if (token !== rendering) return;\n"
    "    const box = el('div','box'), bar = el('div','bar'), bottom = el('div','row foot');\n"
    "    const changed = i => !!prev && (i >= prev.bytes.length || bytes[i] !== prev.bytes[i] || hole(i) !== prev.hole(i));\n"
    "    const pageBytes = 256, offset = el('input'), where = el('span','mono dim');\n"
    "    const prevPage = button('←',() => render(start - pageBytes),'small');\n"
    "    const nextPage = button('→',() => render(start + pageBytes),'small');\n"
    "    prevPage.setAttribute('aria-label','Предыдущие байты'); nextPage.setAttribute('aria-label','Следующие байты');\n"
    "    const nextChange = button('К отличию',async () => {\n"
    "      if (bytes === prev.bytes && availability(d) === availability(other)) {\n"
    "        message.textContent = 'Байты и доступность страниц совпадают.';\n"
    "        return;\n"
    "      }\n"
    "      const origin = cursor;\n"
    "      nextChange.disabled = true;\n"
    "      for (let n = 1; n <= bytes.length; n++) {\n"
    "        if (n % 1048576 === 0) {\n"
    "          await new Promise(resolve => setTimeout(resolve, 0));\n"
    "          if (token !== rendering || cursor !== origin) { nextChange.disabled = false; return; }\n"
    "        }\n"
    "        const i = (cursor + n) % bytes.length;\n"
    "        if (changed(i)) { nextChange.disabled = false; render(i, true); return; }\n"
    "      }\n"
    "      nextChange.disabled = false;\n"
    "      message.textContent = bytes.length === prev.bytes.length ? 'Байты и доступность страниц совпадают.' :\n"
    "        'Совпадает начало. Сравниваемый снимок длиннее на ' + fmt(prev.bytes.length - bytes.length) + ' Б.';\n"
    "    },'small');\n"
    "    nextChange.id = 'nextChange'; nextChange.disabled = !prev;\n"
    "    offset.id = 'offset'; offset.setAttribute('aria-label','Смещение в hex');\n"
    "    offset.onchange = () => {\n"
    "      const s = offset.value.trim(), i = parseInt(s,16);\n"
    "      if (!/^(0x)?[0-9a-f]+$/i.test(s) || i >= bytes.length) { offset.value = '0x' + start.toString(16); return; }\n"
    "      render(i);\n"
    "    };\n"
    "    bar.append(el('strong','mono',d.dump_va),el('span','dim',prev ?\n"
    "      (second ? 'Сравнение с другим запуском' : 'Сравнение с №' + reference.hit) : 'Содержимое'),\n"
    "      el('span','push'),prevPage,offset,nextPage,nextChange);\n"
    "    const scroll = el('div','hex-scroll'), grid = el('div','hexgrid');\n",
    "    scroll.append(grid); box.append(bar,scroll,bottom); body.append(box);\n"
    "    bottom.append(where);\n"
    "    if (prev) bottom.append(el('span','warn','■ Изменено'));\n"
    "    if (availability(d)) bottom.append(el('span','err','?\? Недоступно'));\n"
    "    if (d.sha256) { const ok = el('span','push mint','✓ SHA-256'); ok.title = d.sha256; bottom.append(ok); }\n"
    "    let start = 0, cursor = -1;\n"
    "    function render(pos, focus = false) {\n"
    "      start = Math.min(Math.floor((bytes.length - 1) / pageBytes),Math.max(0,Math.floor(pos / pageBytes))) * pageBytes;\n"
    "      const end = Math.min(start + pageBytes,bytes.length);\n"
    "      cursor = focus ? pos : start - 1;\n"
    "      offset.value = '0x' + start.toString(16);\n"
    "      where.textContent = fmt(start) + '–' + fmt(end - 1) + ' / ' + fmt(bytes.length) + ' Б';\n"
    "      prevPage.disabled = !start; nextPage.disabled = end >= bytes.length;\n"
    "      grid.replaceChildren();\n"
    "      for (let i = start - 16; i < end; i += 16) {\n"
    "        const header = i < start, line = el('div','hexrow');\n"
    "        line.append(el('span','off',header ? 'OFFSET' : i.toString(16).padStart(8,'0')));\n"
    "        let ascii = '';\n"
    "        for (let j = 0; j < 16; j++) {\n"
    "          const k = i + j, b = bytes[k], missing = !header && k < end && hole(k);\n"
    "          const mod = !header && k < end && changed(k);\n"
    "          const cell = el('span','byte' + (missing ? ' hole' : mod ? ' changed' : ''),\n"
    "            header ? hex(j) : k >= end ? '' : missing ? '?\?' : hex(b));\n"
    "          if (!header && k < end) {\n"
    "            cell.title = '+0x' + k.toString(16) + (mod && k < prev.bytes.length ?\n"
    "              '  ·  было ' + (prev.hole(k) ? '?\?' : hex(prev.bytes[k])) : '');\n"
    "            if (focus && k === pos) { cell.style.outline = '1px solid var(--amber)'; cell.id = 'found'; }\n"
    "            ascii += missing ? '?' : b >= 32 && b <= 126 ? String.fromCharCode(b) : '·';\n"
    "          }\n"
    "          line.append(cell);\n"
    "        }\n"
    "        line.append(el('span','ascii',header ? 'ASCII' : ascii)); grid.append(line);\n"
    "      }\n"
    "    }\n"
    "    render(0);\n"
    "    if (d.page_map) {\n"
    "      const m = d.page_map, n = m.count, bits = atob(m.unreadable);\n"
    "      const pages = el('details','box pad'), bad = [];\n"
    "      for (let i = 0; i < n; i++) if (bits.charCodeAt(i >> 3) & (1 << (i & 7))) bad.push(i);\n"
    "      pages.append(el('summary','','Страницы · недоступно ' + fmt(bad.length) + ' из ' + fmt(n)));\n"
    "      const arr = [];\n"
    "      for (let i = 0; i < bad.length; i++) {\n"
    "        const from = bad[i];\n"
    "        while (i + 1 < bad.length && bad[i+1] === bad[i] + 1) i++;\n"
    "        arr.push(from === bad[i] ? String(from) : from + '–' + bad[i]);\n"
    "      }\n"
    "      pages.append(el('pre','',arr.length ? 'Номера с нуля · ' + arr.join(', ') : 'Все страницы прочитаны.'));\n"
    "      body.append(pages);\n"
    "    }\n"
    "  }\n"
    "  $('compareFile').onchange = async e => {\n"
    "    const file = e.target.files[0]; if (!file) return;\n"
    "    const id = ++importId;\n"
    "    try {\n"
    "      const run = parseRun(await file.text());\n"
    "      if (id !== importId) return;\n"
    "      importedName = file.name;\n"
    "      active = mainRun; second = run; load(selected);\n"
    "    } catch (error) { info(error.message); }\n"
    "    e.target.value = '';\n"
    "  };\n"
    "  $('swap').onclick = () => { const target = matched; [active,second] = [second,active]; load(target); };\n"
    "  $('removeCompare').onclick = () => { importId++; active = mainRun; second = null; load(selected); };\n"
    "  $('back').onclick = () => { page--; list(); };\n"
    "  $('forward').onclick = () => { page++; list(); };\n"
    "  $('clear').onclick = () => clear();\n"
    "  for (const id of ['query','module','thread','kind','algorithm','confidence']) $(id).oninput = () => filter(selected);\n"
    "  window.addEventListener('keydown', e => {\n",
    "    if (e.altKey || e.ctrlKey || e.metaKey || /INPUT|SELECT|BUTTON/.test(e.target.tagName)) return;\n"
    "    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {\n"
    "      e.preventDefault();\n"
    "      const next = filtered[filtered.indexOf(selected) + (e.key === 'ArrowUp' ? -1 : 1)];\n"
    "      if (next) jump(next);\n"
    "    }\n"
    "  });\n"
    "  window.addEventListener('resize',resize);\n"
    "  load();\n"
    "});\n"
    "</script>\n"
};

static bool write_report_header(int fd)
{
    size_t written = 0;
    for (size_t i = 0; i < G_N_ELEMENTS(report_template); i++) {
        const char *s = report_template[i];
        if (!write_all(fd, (const uint8_t *)s, strlen(s), &written)) return false;
    }
    return true;
}
